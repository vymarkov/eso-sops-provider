// Copyright 2026.

package authn

import (
	"context"
	"errors"
	"fmt"
	"strings"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// TokenReviewer performs Kubernetes TokenReview (or a test fake).
type TokenReviewer interface {
	Review(ctx context.Context, rawToken string) (authenticated bool, username string, err error)
}

// K8sTokenReviewer calls the Kubernetes authentication API TokenReview endpoint.
type K8sTokenReviewer struct {
	Client kubernetes.Interface
}

// Review implements TokenReviewer.
func (r *K8sTokenReviewer) Review(ctx context.Context, rawToken string) (bool, string, error) {
	if r.Client == nil {
		return false, "", errors.New("kubernetes client is nil")
	}
	resp, err := r.Client.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token: rawToken,
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, "", err
	}
	if resp.Status.Authenticated {
		return true, resp.Status.User.Username, nil
	}
	return false, "", nil
}

// Authenticator resolves a raw bearer or service-account token to a Principal.
type Authenticator struct {
	Reviewer TokenReviewer
	Bearer   []BearerClientCredential
}

var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticate tries bearer hash verification first, then TokenReview.
func (a *Authenticator) Authenticate(ctx context.Context, rawToken string) (Principal, error) {
	if rawToken == "" {
		return nil, ErrUnauthenticated
	}
	if id, ok := MatchBearerToken(rawToken, a.Bearer); ok {
		return BearerClient{ID: id}, nil
	}
	if a.Reviewer == nil {
		return nil, ErrUnauthenticated
	}
	ok, username, err := a.Reviewer.Review(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if !ok || username == "" {
		return nil, ErrUnauthenticated
	}
	sa, err := parseServiceAccountUsername(username)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return sa, nil
}

const serviceAccountUsernamePrefix = "system:serviceaccount:"

func parseServiceAccountUsername(username string) (ServiceAccount, error) {
	if !strings.HasPrefix(username, serviceAccountUsernamePrefix) {
		return ServiceAccount{}, fmt.Errorf("username %q is not a service account", username)
	}
	rest := strings.TrimPrefix(username, serviceAccountUsernamePrefix)
	ns, name, ok := strings.Cut(rest, ":")
	if !ok || ns == "" || name == "" {
		return ServiceAccount{}, fmt.Errorf("username %q: invalid service account form", username)
	}
	return ServiceAccount{Namespace: ns, Name: name}, nil
}
