// Copyright 2026.

package secretsapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
)

const (
	testToken     = "test-bearer-token"
	testClientID  = "eso-client"
	testRepoID    = "cluster/main"
	secretValue   = "super-secret-password-xyz"
	secretAddress = "apps/db"
)

func testHandler(t *testing.T, store *snapshot.Store, policies ...esosopsv1alpha1.AccessPolicy) (*httptest.Server, *bytes.Buffer) {
	t.Helper()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	authN := authn.Authenticator{
		Bearer: []authn.BearerClientCredential{
			{ClientID: testClientID, TokenHash: authn.HashTokenSHA256Hex(testToken)},
		},
	}
	az, err := authz.NewAuthorizer(policies...)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	reg := prometheus.NewRegistry()
	h := NewHandler(HandlerConfig{
		Store:  store,
		AuthN:  authN,
		AuthZ:  az,
		Logger: logger,
		Reg:    reg,
	})

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &logBuf
}

func allowPolicy(clientID string, exact string) esosopsv1alpha1.AccessPolicy {
	return esosopsv1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "policy-" + clientID},
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: clientID}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: exact}},
		},
	}
}

func getSecret(t *testing.T, srv *httptest.Server, ns, name, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/v1/secrets/"+ns+"/"+name, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	return resp
}

func assertNoSecretInAudit(t *testing.T, logBuf *bytes.Buffer) {
	t.Helper()
	if strings.Contains(logBuf.String(), secretValue) {
		t.Fatalf("audit log must not contain secret value bytes; log=%s", logBuf.String())
	}
}

func seedReadyStore(t *testing.T, data map[string][]byte) *snapshot.Store {
	t.Helper()
	s := snapshot.NewStore()
	s.MarkReady()
	err := s.ReplaceRepo(testRepoID, map[address.Address]map[string][]byte{
		address.FromParts("apps", "db"): data,
	})
	if err != nil {
		t.Fatalf("ReplaceRepo: %v", err)
	}
	return s
}

func TestGetSecret200(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"password": []byte(secretValue)})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", testToken)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	var out SecretResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Data["password"] != secretValue {
		t.Fatalf("data[password] = %q, want %q", out.Data["password"], secretValue)
	}
	if !strings.Contains(logBuf.String(), `"decision":"allow"`) {
		t.Fatalf("expected allow audit, log=%s", logBuf.String())
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret401MissingAuth(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"k": []byte("v")})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", "")
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if !strings.Contains(logBuf.String(), `"decision":"deny"`) {
		t.Fatalf("expected deny audit, log=%s", logBuf.String())
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret401ColdStartBeforeAuthZ(t *testing.T) {
	t.Parallel()

	store := snapshot.NewStore()
	_ = store.ReplaceRepo(testRepoID, map[address.Address]map[string][]byte{
		address.FromParts("apps", "db"): {"k": []byte("v")},
	})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", "")
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated cold start status = %d, want 401", resp.StatusCode)
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret503NotReady(t *testing.T) {
	t.Parallel()

	store := snapshot.NewStore()
	_ = store.ReplaceRepo(testRepoID, map[address.Address]map[string][]byte{
		address.FromParts("apps", "db"): {"k": []byte("v")},
	})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", testToken)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret404NotFound(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"k": []byte("v")})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, "apps/missing"))

	resp := getSecret(t, srv, "apps", "missing", testToken)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	assertNoSecretInAudit(t, logBuf)
}

// A client without rights to an address gets 403 whether it exists or not.
func TestGetSecret403NoProbingOfMissingAddresses(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"k": []byte("v")})
	srv, _ := testHandler(t, store, allowPolicy(testClientID, "apps/other"))

	for _, name := range []string{"db", "missing"} {
		resp := getSecret(t, srv, "apps", name, testToken)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("apps/%s: status = %d, want 403", name, resp.StatusCode)
		}
	}
}

func TestGetSecret409Conflict(t *testing.T) {
	t.Parallel()

	s := snapshot.NewStore()
	s.MarkReady()
	addr := address.FromParts("apps", "db")
	_ = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{addr: {"k": []byte("a")}})
	_ = s.ReplaceRepo("repo-b", map[address.Address]map[string][]byte{addr: {"k": []byte("b")}})

	srv, logBuf := testHandler(t, s, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", testToken)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret403Denied(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"password": []byte(secretValue)})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, "other/ns"))

	resp := getSecret(t, srv, "apps", "db", testToken)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 403, body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(logBuf.String(), `"decision":"deny"`) {
		t.Fatalf("expected deny audit, log=%s", logBuf.String())
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestGetSecret401InvalidToken(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"k": []byte("v")})
	srv, logBuf := testHandler(t, store, allowPolicy(testClientID, secretAddress))

	resp := getSecret(t, srv, "apps", "db", "wrong-token")
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	assertNoSecretInAudit(t, logBuf)
}

func TestMetricsIncrementByStatusCode(t *testing.T) {
	t.Parallel()

	store := seedReadyStore(t, map[string][]byte{"password": []byte(secretValue)})
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	authN := authn.Authenticator{
		Bearer: []authn.BearerClientCredential{
			{ClientID: testClientID, TokenHash: authn.HashTokenSHA256Hex(testToken)},
		},
	}
	az, err := authz.NewAuthorizer(allowPolicy(testClientID, secretAddress))
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	reg := prometheus.NewRegistry()
	h := NewHandler(HandlerConfig{Store: store, AuthN: authN, AuthZ: az, Logger: logger, Reg: reg})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	resp := getSecret(t, srv, "apps", "db", testToken)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var got200 float64
	for _, mf := range mfs {
		if mf.GetName() != "eso_sops_provider_secrets_requests_total" {
			continue
		}
		for _, m := range mf.Metric {
			if labelValue(m, "code") == "200" {
				got200 = m.GetCounter().GetValue()
			}
		}
	}
	if got200 != 1 {
		t.Fatalf("counter code=200 = %v, want 1", got200)
	}
}

func labelValue(m *dto.Metric, name string) string {
	for _, lp := range m.Label {
		if lp.GetName() == name {
			return lp.GetValue()
		}
	}
	return ""
}

func TestSnapshotGetClaimMatchesGet(t *testing.T) {
	t.Parallel()

	s := snapshot.NewStore()
	s.MarkReady()
	addr := address.FromParts("ns", "one")
	_ = s.ReplaceRepo("repo-1", map[address.Address]map[string][]byte{
		addr: {"k": []byte("v")},
	})

	data, repo, err := s.GetClaim(addr)
	if err != nil {
		t.Fatalf("GetClaim: %v", err)
	}
	if repo != "repo-1" {
		t.Fatalf("repoID = %q, want repo-1", repo)
	}
	got, err := s.Get(addr)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got["k"]) != string(data["k"]) {
		t.Fatal("GetClaim data mismatch Get")
	}

	_, _, err = s.GetClaim(address.FromParts("missing", "x"))
	if !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("GetClaim missing = %v, want ErrNotFound", err)
	}
}
