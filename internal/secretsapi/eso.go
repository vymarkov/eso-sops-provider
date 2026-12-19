// Copyright 2026.

// Package secretsapi implements the HTTP webhook contract consumed by External
// Secrets Operator's generic webhook provider (ESO 2.14, 2.15, and 3.0 — the
// client is a templated HTTP GET with headers plus result.jsonPath; behavior
// does not vary by ESO minor version).
//
// The HTTP path is GET /v1/secrets/{namespace}/{name}, where remoteRef.key is the
// combined address namespace/name and the client splits it on the first '/' for
// the URL segments.
//
// SecretStore configuration (GetSecretMap-style):
//   - URL: GET https://<host>/v1/secrets/{namespace}/{name} (segments from remoteRef.key).
//   - remoteRef.key in cluster uses form namespace/templateName (address.Address).
//   - result.jsonPath: "$.data" for the full map, or "$.data.<property>" per key.
//
// Auth: Authorization: Bearer <token> from the Kubernetes Secret referenced by
// the SecretStore webhook config.
//
// Success response (200): JSON object with a "data" map of string values.
// v0.1 requires UTF-8 string secret values; non-UTF-8 byte values return HTTP 500.
package secretsapi

// SecretResponse is the successful JSON body for GET /v1/secrets/{namespace}/{name}.
type SecretResponse struct {
	Data map[string]string `json:"data"`
}
