// Copyright 2026.

package authn

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
)

// BearerClientCredential holds a client ID and SHA-256 hex hash of the bearer token.
// Raw tokens must never be stored in this struct after construction.
type BearerClientCredential struct {
	ClientID  string
	TokenHash string // lowercase hex SHA-256 of the raw token
}

// MatchBearerToken returns the client ID when rawToken's SHA-256 hex hash matches
// a configured credential, using constant-time comparison on the decoded hashes.
func MatchBearerToken(rawToken string, creds []BearerClientCredential) (clientID string, ok bool) {
	if rawToken == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(rawToken))
	for _, c := range creds {
		if c.ClientID == "" || c.TokenHash == "" {
			continue
		}
		stored, err := hex.DecodeString(c.TokenHash)
		if err != nil || len(stored) != sha256.Size {
			continue
		}
		if subtle.ConstantTimeCompare(digest[:], stored) == 1 {
			return c.ClientID, true
		}
	}
	return "", false
}

// HashTokenSHA256Hex returns the lowercase hex SHA-256 of rawToken (for tests and config generation).
func HashTokenSHA256Hex(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// ParseSHA256Hex decodes a lowercase hex SHA-256 digest.
func ParseSHA256Hex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("token hash: %w", err)
	}
	if len(b) != sha256.Size {
		return nil, fmt.Errorf("token hash: want %d bytes, got %d", sha256.Size, len(b))
	}
	return b, nil
}
