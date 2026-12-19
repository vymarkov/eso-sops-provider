// Copyright 2026.

package authn

// Principal identifies an authenticated client.
type Principal interface {
	principal()
}

// ServiceAccount is an in-cluster TokenReview identity.
type ServiceAccount struct {
	Namespace string
	Name      string
}

func (ServiceAccount) principal() {}

// BearerClient is an external client authenticated by bearer token hash.
type BearerClient struct {
	ID string
}

func (BearerClient) principal() {}
