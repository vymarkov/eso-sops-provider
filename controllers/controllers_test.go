// Copyright 2026.

package controllers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
)

type spyAnnotator struct {
	mu    sync.Mutex
	calls []map[address.Address]struct{}
}

func (s *spyAnnotator) Annotate(_ context.Context, c map[address.Address]struct{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, c)
	return nil
}

func (s *spyAnnotator) sawDeleteOf(a address.Address) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Delete-time calls are the ones after the initial sync call.
	for _, c := range s.calls[min(1, len(s.calls)):] {
		if _, ok := c[a]; ok {
			return true
		}
	}
	return false
}

type fakeLoader struct {
	mu      sync.Mutex
	secrets map[address.Address]map[string][]byte
	err     error
	calls   int
}

func (f *fakeLoader) Load(_ context.Context, _ LoadInput) (map[address.Address]map[string][]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, "", f.err
	}
	out := map[address.Address]map[string][]byte{}
	for a, d := range f.secrets {
		out[a] = d
	}
	return out, "rev1", nil
}

func (f *fakeLoader) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

var (
	k8s    client.Client
	loader = &fakeLoader{secrets: map[address.Address]map[string][]byte{
		address.FromParts("team", "db"): {"password": []byte("s3cret")},
	}}
	store     = snapshot.NewStore()
	authzr, _ = authz.NewAuthorizer()
	spy       = &spyAnnotator{}
)

func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if dirs, _ := filepath.Glob(filepath.Join("..", "bin", "k8s", "*")); len(dirs) > 0 {
			abs, _ := filepath.Abs(dirs[0])
			os.Setenv("KUBEBUILDER_ASSETS", abs)
		}
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" || os.Getenv("REQUIRE_ENVTEST") != "" {
			println("KUBEBUILDER_ASSETS not set and bin/k8s missing; run `make setup-envtest` (required in CI / make test)")
			os.Exit(1)
		}
		println("KUBEBUILDER_ASSETS not set and bin/k8s missing; run `make setup-envtest`; skipping controllers tests")
		os.Exit(0)
	}

	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		panic(err)
	}
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = esosopsv1alpha1.AddToScheme(scheme)

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		panic(err)
	}
	k8s = mgr.GetClient()
	deps := Deps{Loader: loader, Store: store, Registry: NewWebhookRegistry(), Authorizer: authzr, Annotator: spy}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(NewClusterGitRepositoryReconciler(k8s, deps, "default").SetupWithManager(mgr))
	must(NewGitRepositoryReconciler(k8s, deps).SetupWithManager(mgr))
	must((&AccessPolicyReconciler{Client: k8s, Authorizer: authzr}).SetupWithManager(mgr))

	ctx, cancel := context.WithCancel(context.Background())
	go func() { must(mgr.Start(ctx)) }()
	code := m.Run()
	cancel()
	_ = env.Stop()
	os.Exit(code)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func mkSecret(t *testing.T, ns, name string, data map[string]string) {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, StringData: data}
	if err := k8s.Create(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

func commonSpec() esosopsv1alpha1.GitRepositoryCommonSpec {
	return esosopsv1alpha1.GitRepositoryCommonSpec{
		URL: "https://example.invalid/repo.git", Branch: "main",
		GitTokenSecretRef: esosopsv1alpha1.SecretKeyRef{Name: "git"},
		AgeKeySecretRef:   esosopsv1alpha1.SecretKeyRef{Name: "age"},
		RemovalPolicy:     esosopsv1alpha1.RemovalPolicyStopServing,
		PollInterval:      metav1.Duration{Duration: time.Minute},
	}
}

func TestClusterGitRepositoryReadyThenStopServing(t *testing.T) {
	ctx := context.Background()
	mkSecret(t, "default", "git", map[string]string{"token": "t"})
	mkSecret(t, "default", "age", map[string]string{"keys.txt": "k"})

	repo := &esosopsv1alpha1.ClusterGitRepository{
		ObjectMeta: metav1.ObjectMeta{Name: "main"},
		Spec:       esosopsv1alpha1.ClusterGitRepositorySpec{GitRepositoryCommonSpec: commonSpec(), AllowOwnNamespace: true},
	}
	if err := k8s.Create(ctx, repo); err != nil {
		t.Fatal(err)
	}
	key := client.ObjectKeyFromObject(repo)

	eventually(t, "Ready", func() bool {
		var got esosopsv1alpha1.ClusterGitRepository
		return k8s.Get(ctx, key, &got) == nil && got.Status.Ready && !got.Status.LastSyncTime.IsZero()
	})
	data, repoID, err := store.GetClaim(address.FromParts("team", "db"))
	if err != nil || repoID != "cluster/main" || string(data["password"]) != "s3cret" {
		t.Fatalf("claim = %v %q %v", data, repoID, err)
	}
	if !authzr.Allow(authn.ServiceAccount{Namespace: "team", Name: "x"}, address.FromParts("team", "db"), "cluster/main") {
		t.Fatal("allowOwnNamespace should grant own namespace")
	}

	// A failing sync keeps last-good and reports not ready.
	loader.set(errors.New("boom"))
	var got esosopsv1alpha1.ClusterGitRepository
	if err := k8s.Get(ctx, key, &got); err != nil {
		t.Fatal(err)
	}
	got.Spec.Branch = "other"
	if err := k8s.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	eventually(t, "not ready with error", func() bool {
		var g esosopsv1alpha1.ClusterGitRepository
		return k8s.Get(ctx, key, &g) == nil && !g.Status.Ready && g.Status.LastSyncError == "boom"
	})
	if _, err := store.Get(address.FromParts("team", "db")); err != nil {
		t.Fatalf("last-good must still serve: %v", err)
	}
	loader.set(nil)

	if err := k8s.Delete(ctx, repo); err != nil {
		t.Fatal(err)
	}
	eventually(t, "repo gone", func() bool {
		return apierrors.IsNotFound(k8s.Get(ctx, key, &esosopsv1alpha1.ClusterGitRepository{}))
	})
	if _, err := store.Get(address.FromParts("team", "db")); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("after StopServing want ErrNotFound, got %v", err)
	}
	if !spy.sawDeleteOf(address.FromParts("team", "db")) {
		t.Fatal("StopServing delete must force-sync prior addresses")
	}
	if !store.Ready() {
		t.Fatal("store must be ready after a sync")
	}
	if authzr.Allow(authn.ServiceAccount{Namespace: "team", Name: "x"}, address.FromParts("team", "db"), "cluster/main") {
		t.Fatal("own-namespace grant must be dropped on delete")
	}
}

func TestGitRepositoryDropsForeignNamespaces(t *testing.T) {
	ctx := context.Background()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}}
	if err := k8s.Create(ctx, ns); err != nil {
		t.Fatal(err)
	}
	mkSecret(t, "team", "git", map[string]string{"token": "t"})
	mkSecret(t, "team", "age", map[string]string{"keys.txt": "k"})

	// fakeLoader ignores NSFilter, so the engine's own filter must drop foreign addresses.
	loader.mu.Lock()
	loader.secrets[address.FromParts("other", "x")] = map[string][]byte{"k": []byte("v")}
	loader.mu.Unlock()

	repo := &esosopsv1alpha1.GitRepository{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "r"},
		Spec:       esosopsv1alpha1.GitRepositorySpec{GitRepositoryCommonSpec: commonSpec()},
	}
	if err := k8s.Create(ctx, repo); err != nil {
		t.Fatal(err)
	}
	eventually(t, "Ready", func() bool {
		var g esosopsv1alpha1.GitRepository
		return k8s.Get(ctx, client.ObjectKeyFromObject(repo), &g) == nil && g.Status.Ready
	})
	if _, repoID, err := store.GetClaim(address.FromParts("team", "db")); err != nil || repoID != "team/r" {
		t.Fatalf("team/db claim = %q %v", repoID, err)
	}
	if _, err := store.Get(address.FromParts("other", "x")); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("foreign namespace must not be served, got %v", err)
	}
}

func TestAccessPolicyCompiledIntoAuthorizer(t *testing.T) {
	ctx := context.Background()
	p := &esosopsv1alpha1.AccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "c1"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "a/b"}},
		},
	}
	if err := k8s.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	c := authn.BearerClient{ID: "c1"}
	eventually(t, "policy allowed", func() bool { return authzr.Allow(c, address.FromParts("a", "b"), "cluster/x") })
	if err := k8s.Delete(ctx, p); err != nil {
		t.Fatal(err)
	}
	eventually(t, "policy removed", func() bool { return !authzr.Allow(c, address.FromParts("a", "b"), "cluster/x") })
}

func TestAccessPolicyCELRejectsAmbiguousSelectors(t *testing.T) {
	ctx := context.Background()
	bad := []*esosopsv1alpha1.AccessPolicy{
		{ObjectMeta: metav1.ObjectMeta{Name: "cel-bad-subject"}, Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{Namespace: "a", BearerClientID: "b"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "a/b"}},
		}},
		{ObjectMeta: metav1.ObjectMeta{Name: "cel-bad-address"}, Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "b"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "a/b", Prefix: "a/"}},
		}},
	}
	for _, p := range bad {
		if err := k8s.Create(ctx, p); err == nil {
			t.Errorf("%s: want API rejection", p.Name)
			_ = k8s.Delete(ctx, p)
		}
	}
}
