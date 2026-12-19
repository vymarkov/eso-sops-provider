// Copyright 2026.

package sopssecret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"go.yaml.in/yaml/v3"
)

const (
	sopsSecretAPIVersion = "isindir.github.com/v1alpha3"
	sopsSecretKind       = "SopsSecret"
)

// ErrUnsupportedResource is returned when YAML is not a SopsSecret v1alpha3.
var ErrUnsupportedResource = errors.New("unsupported apiVersion or kind")

// ErrNotEncrypted is returned for a SopsSecret without SOPS metadata: a plaintext
// commit is refused instead of being served.
var ErrNotEncrypted = errors.New("SopsSecret is not SOPS-encrypted")

// ErrDuplicateAddress is returned when LoadTree indexes the same namespace/name twice.
var ErrDuplicateAddress = errors.New("duplicate secret template address")

// Template is one decrypted secret template from a SopsSecret CR.
type Template struct {
	Namespace string
	Name      string
	Data      map[string][]byte
}

type secretTemplate struct {
	Name        string            `yaml:"name"`
	Data        map[string]string `yaml:"data"`
	StringData  map[string]string `yaml:"stringData"`
	Type        string            `yaml:"type"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

type sopsSecretDocument struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Spec struct {
		SecretTemplates []secretTemplate `yaml:"secretTemplates"`
	} `yaml:"spec"`
}

// LoadDecrypted decrypts encrypted SopsSecret YAML and returns secret templates.
func LoadDecrypted(yamlBytes []byte, identities []age.Identity) ([]Template, error) {
	if !isSopsSecretResource(yamlBytes) {
		return nil, fmt.Errorf("%w: apiVersion=%q kind=%q", ErrUnsupportedResource, peekAPIVersion(yamlBytes), peekKind(yamlBytes))
	}

	if !hasSopsMetadata(yamlBytes) {
		return nil, ErrNotEncrypted
	}
	plain, err := decryptYAML(yamlBytes, identities)
	if err != nil {
		return nil, err
	}
	return templatesFromYAML(plain)
}

// FileErrors maps a repo-relative path to why that file could not be loaded.
// LoadTree returns it alongside the templates of every file that did load.
type FileErrors map[string]error

func (e FileErrors) Error() string {
	paths := make([]string, 0, len(e))
	for p := range e {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	msgs := make([]string, 0, len(paths))
	for _, p := range paths {
		msgs = append(msgs, p+": "+e[p].Error())
	}
	return fmt.Sprintf("%d file(s) failed: %s", len(e), strings.Join(msgs, "; "))
}

// LoadTree decrypts SopsSecret files and indexes their templates by address.
// Non-SopsSecret YAML is skipped. A file that fails to decrypt or parse is left
// out and reported in a FileErrors error; the other files are still returned,
// with src naming the file each address came from. A duplicate address is a
// hard error (nil maps).
func LoadTree(
	files map[string][]byte,
	identities []age.Identity,
	namespaceFilter *string,
) (out map[address.Address]map[string][]byte, src map[address.Address]string, err error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	out = make(map[address.Address]map[string][]byte)
	src = make(map[address.Address]string)
	failed := FileErrors{}
	for _, path := range paths {
		raw := files[path]
		if !isSopsSecretResource(raw) {
			continue
		}
		templates, err := LoadDecrypted(raw, identities)
		if err != nil {
			failed[path] = err
			continue
		}
		for _, tmpl := range templates {
			if namespaceFilter != nil && tmpl.Namespace != *namespaceFilter {
				continue
			}
			addr := address.FromParts(tmpl.Namespace, tmpl.Name)
			if _, exists := out[addr]; exists {
				return nil, nil, fmt.Errorf("%w: %s/%s", ErrDuplicateAddress, addr.Namespace, addr.Name)
			}
			out[addr] = tmpl.Data
			src[addr] = path
		}
	}
	if len(failed) > 0 {
		return out, src, failed
	}
	return out, src, nil
}

func templatesFromYAML(plain []byte) ([]Template, error) {
	var doc sopsSecretDocument
	if err := yaml.Unmarshal(plain, &doc); err != nil {
		return nil, fmt.Errorf("unmarshal SopsSecret: %w", err)
	}
	if doc.APIVersion != sopsSecretAPIVersion || doc.Kind != sopsSecretKind {
		return nil, fmt.Errorf("%w: apiVersion=%q kind=%q", ErrUnsupportedResource, doc.APIVersion, doc.Kind)
	}
	if doc.Metadata.Namespace == "" || doc.Metadata.Name == "" {
		return nil, errors.New("metadata.name and metadata.namespace are required")
	}

	templates := make([]Template, 0, len(doc.Spec.SecretTemplates))
	for _, st := range doc.Spec.SecretTemplates {
		if st.Name == "" {
			return nil, errors.New("secretTemplates[].name is required")
		}
		data, err := mergeTemplateData(st.Data, st.StringData)
		if err != nil {
			return nil, err
		}
		templates = append(templates, Template{
			Namespace: doc.Metadata.Namespace,
			Name:      st.Name,
			Data:      data,
		})
	}
	return templates, nil
}

func isSopsSecretResource(yamlBytes []byte) bool {
	return peekAPIVersion(yamlBytes) == sopsSecretAPIVersion && peekKind(yamlBytes) == sopsSecretKind
}

func peekAPIVersion(yamlBytes []byte) string {
	var head struct {
		APIVersion string `yaml:"apiVersion"`
	}
	_ = yaml.Unmarshal(yamlBytes, &head)
	return head.APIVersion
}

func peekKind(yamlBytes []byte) string {
	var head struct {
		Kind string `yaml:"kind"`
	}
	_ = yaml.Unmarshal(yamlBytes, &head)
	return head.Kind
}

func hasSopsMetadata(yamlBytes []byte) bool {
	var top map[string]any
	if err := yaml.Unmarshal(yamlBytes, &top); err != nil {
		return false
	}
	_, ok := top["sops"]
	return ok
}

func decryptYAML(ciphertext []byte, identities []age.Identity) ([]byte, error) {
	store := yamlstore.NewStore(&config.NewStoresConfig().YAML)
	tree, err := store.LoadEncryptedFile(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("load encrypted file: %w", err)
	}

	ks := keyservice.NewCustomLocalClient(&ageKeyService{ids: sopsage.ParsedIdentities(identities)})
	dataKey, err := tree.Metadata.GetDataKeyWithKeyServices(
		[]keyservice.KeyServiceClient{ks},
		[]string{sopsage.KeyTypeIdentifier},
	)
	if err != nil {
		return nil, fmt.Errorf("decrypt data key: %w", err)
	}

	cipher := aes.NewCipher()
	mac, err := tree.Decrypt(dataKey, cipher)
	if err != nil {
		return nil, fmt.Errorf("decrypt tree: %w", err)
	}

	originalMac, err := cipher.Decrypt(
		tree.Metadata.MessageAuthenticationCode,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		return nil, fmt.Errorf("decrypt mac: %w", err)
	}
	if originalMac != mac {
		return nil, errors.New("sops mac mismatch")
	}

	plain, err := store.EmitPlainFile(tree.Branches)
	if err != nil {
		return nil, fmt.Errorf("emit plaintext: %w", err)
	}
	return plain, nil
}

// ageKeyService decrypts and encrypts age master keys using injected identities.
type ageKeyService struct {
	keyservice.UnimplementedKeyServiceServer
	ids sopsage.ParsedIdentities
}

func (s *ageKeyService) Encrypt(_ context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
	ageKey := req.GetKey().GetAgeKey()
	if ageKey == nil {
		return nil, errors.New("age key required")
	}
	mk := sopsage.MasterKey{Recipient: ageKey.Recipient}
	s.ids.ApplyToMasterKey(&mk)
	if err := mk.Encrypt(req.Plaintext); err != nil {
		return nil, err
	}
	return &keyservice.EncryptResponse{Ciphertext: mk.EncryptedDataKey()}, nil
}

func (s *ageKeyService) Decrypt(_ context.Context, req *keyservice.DecryptRequest) (*keyservice.DecryptResponse, error) {
	ageKey := req.GetKey().GetAgeKey()
	if ageKey == nil {
		return nil, errors.New("age key required")
	}
	mk := sopsage.MasterKey{Recipient: ageKey.Recipient}
	s.ids.ApplyToMasterKey(&mk)
	mk.SetEncryptedDataKey(req.Ciphertext)
	plain, err := mk.Decrypt()
	if err != nil {
		return nil, err
	}
	return &keyservice.DecryptResponse{Plaintext: plain}, nil
}

// ParseIdentities parses one or more age private keys from a keys.txt-style blob.
func ParseIdentities(keyMaterial []byte) ([]age.Identity, error) {
	return age.ParseIdentities(bytes.NewReader(keyMaterial))
}
