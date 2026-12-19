// Copyright 2026.

package controllers

import (
	"github.com/vymarkov/eso-sops-provider/internal/authz"
	"github.com/vymarkov/eso-sops-provider/internal/forcesync"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
)

// Deps are the shared collaborators for the repository reconcilers.
type Deps struct {
	Loader     Loader
	Store      *snapshot.Store
	Registry   *WebhookRegistry
	Annotator  *forcesync.Annotator // nil disables force-sync
	Authorizer *authz.Authorizer
}
