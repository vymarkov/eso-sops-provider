// Copyright 2026.

package authn

import (
	"context"
	"errors"
	"testing"
)

type mapTokenReviewer map[string]string

func (m mapTokenReviewer) Review(_ context.Context, rawToken string) (bool, string, error) {
	u, ok := m[rawToken]
	return ok, u, nil
}

func TestBearerMatchConstantTime(t *testing.T) {
	t.Parallel()

	tokenA := "client-a-secret-token"
	tokenB := "client-b-secret-token"
	creds := []BearerClientCredential{
		{ClientID: "client-a", TokenHash: HashTokenSHA256Hex(tokenA)},
		{ClientID: "client-b", TokenHash: HashTokenSHA256Hex(tokenB)},
	}

	id, ok := MatchBearerToken(tokenA, creds)
	if !ok || id != "client-a" {
		t.Fatalf("MatchBearerToken A = (%q, %v)", id, ok)
	}
	id, ok = MatchBearerToken(tokenB, creds)
	if !ok || id != "client-b" {
		t.Fatalf("MatchBearerToken B = (%q, %v)", id, ok)
	}
	_, ok = MatchBearerToken("wrong", creds)
	if ok {
		t.Fatal("wrong token must not match")
	}
}

func TestAuthenticatorBearerBeforeTokenReview(t *testing.T) {
	t.Parallel()

	shared := "dual-purpose-token"
	auth := Authenticator{
		Reviewer: mapTokenReviewer{
			shared: "system:serviceaccount:other:sa",
		},
		Bearer: []BearerClientCredential{
			{ClientID: "bearer-wins", TokenHash: HashTokenSHA256Hex(shared)},
		},
	}

	p, err := auth.Authenticate(context.Background(), shared)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	b, ok := p.(BearerClient)
	if !ok || b.ID != "bearer-wins" {
		t.Fatalf("principal = %#v", p)
	}
}

func TestAuthenticatorTokenReviewServiceAccount(t *testing.T) {
	t.Parallel()

	auth := Authenticator{
		Reviewer: mapTokenReviewer{
			"sa-token": "system:serviceaccount:apps:eso",
		},
	}

	p, err := auth.Authenticate(context.Background(), "sa-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	sa, ok := p.(ServiceAccount)
	if !ok {
		t.Fatalf("principal type %T", p)
	}
	if sa.Namespace != "apps" || sa.Name != "eso" {
		t.Fatalf("SA = %+v", sa)
	}
}

func TestAuthenticatorRejectsNonServiceAccountUsername(t *testing.T) {
	t.Parallel()

	auth := Authenticator{
		Reviewer: mapTokenReviewer{
			"user-token": "jane",
		},
	}

	_, err := auth.Authenticate(context.Background(), "user-token")
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("err = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticatorEmptyToken(t *testing.T) {
	t.Parallel()

	auth := Authenticator{}
	_, err := auth.Authenticate(context.Background(), "")
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("err = %v", err)
	}
}
