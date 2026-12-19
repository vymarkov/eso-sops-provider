// Copyright 2026.

package controllers

import (
	"sync"

	"github.com/vymarkov/eso-sops-provider/internal/githook"
)

// WebhookRegistry maps webhook path IDs to verification secrets and refresh callbacks.
type WebhookRegistry struct {
	mu     sync.RWMutex
	routes map[string]githook.Route
	byRepo map[string]string // repoID -> pathID
}

// NewWebhookRegistry returns an empty registry.
func NewWebhookRegistry() *WebhookRegistry {
	return &WebhookRegistry{routes: map[string]githook.Route{}, byRepo: map[string]string{}}
}

// Set registers (or replaces) the route for repoID.
func (r *WebhookRegistry) Set(repoID, pathID string, secret []byte, wake func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.byRepo[repoID]; ok && old != pathID {
		delete(r.routes, old)
	}
	r.byRepo[repoID] = pathID
	r.routes[pathID] = githook.Route{Secret: secret, OnValid: func(string) {
		if wake != nil {
			wake()
		}
	}}
}

// Remove drops the route registered for repoID.
func (r *WebhookRegistry) Remove(repoID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.byRepo[repoID]; ok {
		delete(r.routes, p)
		delete(r.byRepo, repoID)
	}
}

// Lookup is the githook.HandlerConfig.Lookup implementation.
func (r *WebhookRegistry) Lookup(pathID string) (githook.Route, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rt, ok := r.routes[pathID]
	return rt, ok
}
