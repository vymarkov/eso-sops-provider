// Copyright 2026.

package snapshot

import (
	"errors"
	"sync"
	"time"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
)

var (
	ErrNotReady = errors.New("snapshot store not ready")
	ErrNotFound = errors.New("secret address not found")
	ErrConflict = errors.New("secret address claimed by multiple repositories")
)

type repoEntry struct {
	secrets map[address.Address]map[string][]byte

	removed   bool
	policy    esosopsv1alpha1.RemovalPolicy
	removedAt time.Time
	grace     time.Duration
}

// Store holds the global decrypted-secret snapshot across Git repositories.
type Store struct {
	mu    sync.RWMutex
	ready bool
	now   func() time.Time
	repos map[string]*repoEntry
}

// NewStore returns an empty snapshot store.
func NewStore() *Store {
	return newStoreWithClock(time.Now)
}

func newStoreWithClock(clock func() time.Time) *Store {
	return &Store{
		now:   clock,
		repos: make(map[string]*repoEntry),
	}
}

// MarkReady marks the store as serving after the first successful sync of any repo.
func (s *Store) MarkReady() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = true
}

// Ready reports whether MarkReady has been called.
func (s *Store) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready
}

// ReplaceRepo atomically replaces all secrets contributed by repoID.
// An empty secrets map clears that repo's contribution. Any earlier removal state
// (Retain / StopServingAfter) for repoID is discarded.
func (s *Store) ReplaceRepo(repoID string, secrets map[address.Address]map[string][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Always start from a fresh entry so a recreated repo with the same ID does not
	// inherit removed/grace/policy state from an earlier RemoveRepo.
	s.repos[repoID] = &repoEntry{secrets: deepCopyAddressMap(secrets)}
	return nil
}

// Get returns decrypted secret data for addr.
func (s *Store) Get(addr address.Address) (map[string][]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, _, err := s.getClaimLocked(addr)
	return data, err
}

// GetClaim returns decrypted secret data and the single claiming repoID for addr.
func (s *Store) GetClaim(addr address.Address) (map[string][]byte, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getClaimLocked(addr)
}

// RemoveRepo applies removalPolicy when a repository CR is deleted or disabled.
func (s *Store) RemoveRepo(repoID string, policy esosopsv1alpha1.RemovalPolicy, grace time.Duration, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.repos[repoID]
	if entry == nil {
		return
	}

	switch policy {
	case esosopsv1alpha1.RemovalPolicyStopServing:
		delete(s.repos, repoID)
	case esosopsv1alpha1.RemovalPolicyRetain:
		entry.removed = true
		entry.policy = policy
	case esosopsv1alpha1.RemovalPolicyStopServingAfter:
		entry.removed = true
		entry.policy = policy
		entry.removedAt = now
		entry.grace = grace
	default:
		delete(s.repos, repoID)
	}
}

func (s *Store) getClaimLocked(addr address.Address) (map[string][]byte, string, error) {
	if !s.ready {
		return nil, "", ErrNotReady
	}

	var (
		found     map[string][]byte
		repoID    string
		claimants int
	)

	now := s.now()
	for id, entry := range s.repos {
		if !repoServes(entry, now) {
			continue
		}
		data, ok := entry.secrets[addr]
		if !ok {
			continue
		}
		claimants++
		if claimants == 1 {
			found = data
			repoID = id
		}
	}

	if claimants > 1 {
		return nil, "", ErrConflict
	}
	if claimants == 0 {
		return nil, "", ErrNotFound
	}
	return deepCopySecretMap(found), repoID, nil
}

func repoServes(entry *repoEntry, now time.Time) bool {
	if !entry.removed {
		return true
	}
	switch entry.policy {
	case esosopsv1alpha1.RemovalPolicyRetain:
		return true
	case esosopsv1alpha1.RemovalPolicyStopServingAfter:
		return now.Before(entry.removedAt.Add(entry.grace))
	default:
		return false
	}
}

func deepCopyAddressMap(in map[address.Address]map[string][]byte) map[address.Address]map[string][]byte {
	if in == nil {
		return nil
	}
	out := make(map[address.Address]map[string][]byte, len(in))
	for addr, data := range in {
		out[addr] = deepCopySecretMap(data)
	}
	return out
}

func deepCopySecretMap(in map[string][]byte) map[string][]byte {
	if in == nil {
		return nil
	}
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		b := make([]byte, len(v))
		copy(b, v)
		out[k] = b
	}
	return out
}
