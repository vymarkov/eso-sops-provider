// Copyright 2026.

package authz

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
)

func addr(ns, name string) address.Address {
	return address.FromParts(ns, name)
}

func TestClientACannotReadClientBSecret(t *testing.T) {
	t.Parallel()

	tokenA := "client-a-secret-token"
	tokenB := "client-b-secret-token"

	auth := authn.Authenticator{
		Bearer: []authn.BearerClientCredential{
			{ClientID: "client-a", TokenHash: authn.HashTokenSHA256Hex(tokenA)},
			{ClientID: "client-b", TokenHash: authn.HashTokenSHA256Hex(tokenB)},
		},
	}

	ctx := t.Context()
	principalA, err := auth.Authenticate(ctx, tokenA)
	if err != nil {
		t.Fatalf("auth A: %v", err)
	}
	principalB, err := auth.Authenticate(ctx, tokenB)
	if err != nil {
		t.Fatalf("auth B: %v", err)
	}

	repo := "cluster/main"

	az, err := NewAuthorizer(
		esosopsv1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy-a"},
			Spec: esosopsv1alpha1.AccessPolicySpec{
				Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "client-a"}},
				AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "team-a/db"}},
			},
		},
		esosopsv1alpha1.AccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy-b"},
			Spec: esosopsv1alpha1.AccessPolicySpec{
				Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "client-b"}},
				AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "team-b/db"}},
			},
		},
	)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	secretA := addr("team-a", "db")
	secretB := addr("team-b", "db")

	if !az.Allow(principalA, secretA, repo) {
		t.Fatal("client A must read own secret")
	}
	if az.Allow(principalA, secretB, repo) {
		t.Fatal("client A must not read client B secret")
	}
	if !az.Allow(principalB, secretB, repo) {
		t.Fatal("client B must read own secret")
	}
	if az.Allow(principalB, secretA, repo) {
		t.Fatal("client B must not read client A secret")
	}
}

func TestSubjectRequiresExactlyOneSelector(t *testing.T) {
	t.Parallel()

	cases := []esosopsv1alpha1.AccessPolicySubject{
		{},
		{
			ServiceAccount: &esosopsv1alpha1.ServiceAccountSubject{Namespace: "a", Name: "b"},
			Namespace:      "a",
		},
		{
			BearerClientID: "x",
			Namespace:      "a",
		},
	}
	for _, sub := range cases {
		if err := ValidateAccessPolicySubject(sub); err == nil {
			t.Fatalf("subject %#v should be invalid", sub)
		}
	}

	valid := esosopsv1alpha1.AccessPolicySubject{
		ServiceAccount: &esosopsv1alpha1.ServiceAccountSubject{Namespace: "ns", Name: "sa"},
	}
	if err := ValidateAccessPolicySubject(valid); err != nil {
		t.Fatalf("valid subject: %v", err)
	}
}

func TestNewAuthorizerRejectsAmbiguousSubject(t *testing.T) {
	t.Parallel()

	_, err := NewAuthorizer(esosopsv1alpha1.AccessPolicy{
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects: []esosopsv1alpha1.AccessPolicySubject{
				{BearerClientID: "a", Namespace: "ns"},
			},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "ns/x"}},
		},
	})
	if err == nil {
		t.Fatal("expected error for ambiguous subject")
	}
}

func TestServiceAccountExactAndNamespaceWide(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer(esosopsv1alpha1.AccessPolicy{
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects: []esosopsv1alpha1.AccessPolicySubject{
				{ServiceAccount: &esosopsv1alpha1.ServiceAccountSubject{Namespace: "apps", Name: "one"}},
				{Namespace: "shared"},
			},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: "apps/one"}},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	target := addr("apps", "one")
	if !az.Allow(authn.ServiceAccount{Namespace: "apps", Name: "one"}, target, "cluster/r") {
		t.Fatal("exact SA should match")
	}
	if !az.Allow(authn.ServiceAccount{Namespace: "shared", Name: "any"}, target, "cluster/r") {
		t.Fatal("namespace-wide SA should match")
	}
	if az.Allow(authn.ServiceAccount{Namespace: "other", Name: "any"}, target, "cluster/r") {
		t.Fatal("unrelated SA must not match")
	}
}

func TestAddressPrefixTeamSlashNotTeamEvil(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer(esosopsv1alpha1.AccessPolicy{
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "c"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Prefix: "team/"}},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	p := authn.BearerClient{ID: "c"}
	if !az.Allow(p, addr("team", "secret"), "cluster/r") {
		t.Fatal("prefix team/ must allow team/secret")
	}
	if az.Allow(p, addr("team-evil", "secret"), "cluster/r") {
		t.Fatal("prefix team/ must deny team-evil/secret")
	}
}

func TestAddressPrefixBareTeamNotTeamEvil(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer(esosopsv1alpha1.AccessPolicy{
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "c"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Prefix: "team"}},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	p := authn.BearerClient{ID: "c"}
	if !az.Allow(p, addr("team", "secret"), "cluster/r") {
		t.Fatal("prefix team must allow team/secret")
	}
	if az.Allow(p, addr("team-evil", "secret"), "cluster/r") {
		t.Fatal("prefix team must deny team-evil/secret")
	}
	if az.Allow(p, addr("team-prod", "x"), "cluster/r") {
		t.Fatal("prefix team must not match team-prod via namespace bleed")
	}
}

func TestRepositoryRefBinding(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer(esosopsv1alpha1.AccessPolicy{
		Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects: []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: "c"}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{
				{Exact: "ns/s"},
			},
			RepositoryRefs: []esosopsv1alpha1.RepositoryRef{{Name: "main"}},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}

	p := authn.BearerClient{ID: "c"}
	a := addr("ns", "s")
	if !az.Allow(p, a, "cluster/main") {
		t.Fatal("cluster/main should match cluster ref")
	}
	if az.Allow(p, a, "other/wrong") {
		t.Fatal("wrong repo must deny")
	}
}
func TestOwnNamespaceRepos(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer()
	if err != nil {
		t.Fatal(err)
	}
	sa := authn.ServiceAccount{Namespace: "team", Name: "eso"}

	if az.Allow(sa, addr("team", "db"), "cluster/r") {
		t.Fatal("own namespace must be denied by default")
	}
	az.SetOwnNamespaceRepos(map[string]bool{"cluster/r": true})
	if !az.Allow(sa, addr("team", "db"), "cluster/r") {
		t.Fatal("own namespace should be allowed when flag set")
	}
	if az.Allow(sa, addr("other", "db"), "cluster/r") {
		t.Fatal("other namespace must stay denied")
	}
	if az.Allow(sa, addr("team", "db"), "cluster/other") {
		t.Fatal("other repo must stay denied")
	}
	if az.Allow(authn.BearerClient{ID: "x"}, addr("team", "db"), "cluster/r") {
		t.Fatal("bearer client has no own namespace")
	}
}

func TestSetPoliciesSkipsInvalidAndAppliesValid(t *testing.T) {
	t.Parallel()

	az, err := NewAuthorizer()
	if err != nil {
		t.Fatal(err)
	}
	policy := func(client, exact string) esosopsv1alpha1.AccessPolicy {
		return esosopsv1alpha1.AccessPolicy{Spec: esosopsv1alpha1.AccessPolicySpec{
			Subjects:         []esosopsv1alpha1.AccessPolicySubject{{BearerClientID: client}},
			AllowedAddresses: []esosopsv1alpha1.AllowedAddress{{Exact: exact}},
		}}
	}
	bad := esosopsv1alpha1.AccessPolicy{}
	bad.Name = "bad"
	bad.Spec.Subjects = []esosopsv1alpha1.AccessPolicySubject{{}}

	if err := az.SetPolicies([]esosopsv1alpha1.AccessPolicy{policy("c", "a/b"), policy("d", "a/c")}); err != nil {
		t.Fatal(err)
	}

	// Revoke c, keep d, and add an invalid policy: the revocation must still take effect.
	err = az.SetPolicies([]esosopsv1alpha1.AccessPolicy{bad, policy("d", "a/c")})
	if err == nil {
		t.Fatal("want informational error for skipped policy")
	}
	if az.Allow(authn.BearerClient{ID: "c"}, addr("a", "b"), "cluster/r") {
		t.Fatal("revoked policy must no longer grant access")
	}
	if !az.Allow(authn.BearerClient{ID: "d"}, addr("a", "c"), "cluster/r") {
		t.Fatal("valid policy must stay in effect")
	}
}
