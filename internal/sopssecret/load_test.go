package sopssecret

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"github.com/getsops/sops/v3/version"
	"github.com/vymarkov/eso-sops-provider/internal/address"
)

func TestMergeTemplateDataStringDataWins(t *testing.T) {
	t.Parallel()

	got, err := mergeTemplateData(
		map[string]string{"key": "b2xk"}, // "old"
		map[string]string{"key": "new"},
	)
	if err != nil {
		t.Fatalf("mergeTemplateData: %v", err)
	}
	if string(got["key"]) != "new" {
		t.Fatalf("stringData precedence = %q, want %q", got["key"], "new")
	}
}

func TestLoadDecryptedRejectsWrongAPIVersion(t *testing.T) {
	t.Parallel()

	plain := []byte(`apiVersion: isindir.github.com/v1alpha2
kind: SopsSecret
metadata:
  name: x
  namespace: ns
spec:
  secretTemplates:
    - name: x
      stringData:
        k: v
`)
	_, err := LoadDecrypted(plain, nil)
	if !errors.Is(err, ErrUnsupportedResource) {
		t.Fatalf("LoadDecrypted = %v, want ErrUnsupportedResource", err)
	}
}

func TestLoadDecryptedDecryptsAgeEncryptedSopsSecret(t *testing.T) {
	t.Parallel()

	identity := mustGenerateAgeIdentity(t)
	recipient := identity.Recipient().String()
	identities := []age.Identity{identity}

	plain := []byte(fmt.Sprintf(`apiVersion: isindir.github.com/v1alpha3
kind: SopsSecret
metadata:
  name: cr-name
  namespace: apps
spec:
  secretTemplates:
    - name: db-creds
      data:
        USER: %s
      stringData:
        PASSWORD: supersecret
`, mustB64("admin")))

	encrypted := encryptTestYAML(t, plain, identities, recipient)

	templates, err := LoadDecrypted(encrypted, identities)
	if err != nil {
		t.Fatalf("LoadDecrypted: %v", err)
	}
	if len(templates) != 1 {
		t.Fatalf("len(templates) = %d, want 1", len(templates))
	}
	tmpl := templates[0]
	if tmpl.Namespace != "apps" || tmpl.Name != "db-creds" {
		t.Fatalf("template = %+v, want apps/db-creds", tmpl)
	}
	if string(tmpl.Data["USER"]) != "admin" {
		t.Fatalf("USER = %q, want admin", tmpl.Data["USER"])
	}
	if string(tmpl.Data["PASSWORD"]) != "supersecret" {
		t.Fatalf("PASSWORD = %q, want supersecret", tmpl.Data["PASSWORD"])
	}
}

func TestLoadTreeDecryptFailureKeepsOtherFiles(t *testing.T) {
	t.Parallel()

	goodIdentity := mustGenerateAgeIdentity(t)
	goodRecipient := goodIdentity.Recipient().String()
	goodIDs := []age.Identity{goodIdentity}

	goodPlain := []byte(`apiVersion: isindir.github.com/v1alpha3
kind: SopsSecret
metadata:
  name: ok
  namespace: ns
spec:
  secretTemplates:
    - name: ok
      stringData:
        k: v
`)
	goodEncrypted := encryptTestYAML(t, goodPlain, goodIDs, goodRecipient)

	badIdentity := mustGenerateAgeIdentity(t)
	badRecipient := badIdentity.Recipient().String()
	badEncrypted := encryptTestYAML(t, goodPlain, []age.Identity{badIdentity}, badRecipient)

	tree, src, err := LoadTree(map[string][]byte{
		"a.yaml": goodEncrypted,
		"b.yaml": badEncrypted,
	}, goodIDs, nil)
	var fe FileErrors
	if !errors.As(err, &fe) || len(fe) != 1 || fe["b.yaml"] == nil {
		t.Fatalf("LoadTree err = %v, want FileErrors for b.yaml only", err)
	}
	addr := address.FromParts("ns", "ok")
	if string(tree[addr]["k"]) != "v" || src[addr] != "a.yaml" {
		t.Fatalf("good file lost: tree=%v src=%v", tree, src)
	}
}

func TestLoadTreeDuplicateAddressReturnsError(t *testing.T) {
	t.Parallel()

	identity := mustGenerateAgeIdentity(t)
	recipient := identity.Recipient().String()
	ids := []age.Identity{identity}

	mk := func(metaName, tmplName string) []byte {
		plain := []byte(fmt.Sprintf(`apiVersion: isindir.github.com/v1alpha3
kind: SopsSecret
metadata:
  name: %s
  namespace: apps
spec:
  secretTemplates:
    - name: %s
      stringData:
        k: v
`, metaName, tmplName))
		return encryptTestYAML(t, plain, ids, recipient)
	}

	tree, _, err := LoadTree(map[string][]byte{
		"a.yaml": mk("cr-a", "shared"),
		"b.yaml": mk("cr-b", "shared"),
	}, ids, nil)
	if !errors.Is(err, ErrDuplicateAddress) {
		t.Fatalf("LoadTree = %v, want ErrDuplicateAddress", err)
	}
	if len(tree) != 0 {
		t.Fatalf("LoadTree map = %#v, want empty on duplicate", tree)
	}
}

func TestLoadTreeNamespaceFilter(t *testing.T) {
	t.Parallel()

	identity := mustGenerateAgeIdentity(t)
	recipient := identity.Recipient().String()
	ids := []age.Identity{identity}

	mk := func(ns, name string) []byte {
		plain := []byte(fmt.Sprintf(`apiVersion: isindir.github.com/v1alpha3
kind: SopsSecret
metadata:
  name: cr
  namespace: %s
spec:
  secretTemplates:
    - name: %s
      stringData:
        token: value
`, ns, name))
		return encryptTestYAML(t, plain, ids, recipient)
	}

	wantNS := "target"
	tree, _, err := LoadTree(map[string][]byte{
		"keep.yaml": mk(wantNS, "one"),
		"drop.yaml": mk("other", "two"),
	}, ids, &wantNS)
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}
	if len(tree) != 1 {
		t.Fatalf("len(tree) = %d, want 1", len(tree))
	}
	addr := address.FromParts(wantNS, "one")
	if _, ok := tree[addr]; !ok {
		t.Fatalf("missing address %#v in %#v", addr, tree)
	}
}

func TestLoadTreeSkipsNonSopsSecretYAML(t *testing.T) {
	t.Parallel()

	identity := mustGenerateAgeIdentity(t)
	tree, _, err := LoadTree(map[string][]byte{
		"readme.yaml": []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: x
  namespace: ns
data:
  k: v
`),
	}, []age.Identity{identity}, nil)
	if err != nil {
		t.Fatalf("LoadTree: %v", err)
	}
	if len(tree) != 0 {
		t.Fatalf("len(tree) = %d, want 0", len(tree))
	}
}

func mustGenerateAgeIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // SOPS age recipients are X25519
	if err != nil {
		t.Fatalf("GenerateX25519Identity: %v", err)
	}
	return id
}

func mustB64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func encryptTestYAML(t *testing.T, plain []byte, identities []age.Identity, recipient string) []byte {
	t.Helper()

	store := yamlstore.NewStore(&config.NewStoresConfig().YAML)
	branches, err := store.LoadPlainFile(plain)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}

	ageKey, err := sopsage.MasterKeyFromRecipient(recipient)
	if err != nil {
		t.Fatalf("MasterKeyFromRecipient: %v", err)
	}

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:      []sops.KeyGroup{{ageKey}},
			EncryptedRegex: `^(data|stringData)$`,
			Version:        version.Version,
		},
	}

	svc := &ageKeyService{ids: sopsage.ParsedIdentities(identities)}
	ks := keyservice.NewCustomLocalClient(svc)
	dataKey, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKeyWithKeyServices: %v", errs)
	}

	cipher := aes.NewCipher()
	tree.Metadata.LastModified = time.Now().UTC()
	unencryptedMac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt: %v", err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		unencryptedMac,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt mac: %v", err)
	}

	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}
	return out
}
