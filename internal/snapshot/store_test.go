package snapshot

import (
	"errors"
	"testing"
	"time"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
)

func addr(ns, name string) address.Address {
	return address.FromParts(ns, name)
}

func TestGetNotReadyIsErrNotReady(t *testing.T) {
	t.Parallel()

	s := NewStore()
	err := s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		addr("ns", "one"): {"k": []byte("v")},
	})
	if err != nil {
		t.Fatalf("ReplaceRepo: %v", err)
	}

	_, err = s.Get(addr("ns", "one"))
	if !errors.Is(err, ErrNotReady) {
		t.Fatalf("Get before MarkReady = %v, want ErrNotReady", err)
	}
}

func TestReplaceRepoThenGet(t *testing.T) {
	t.Parallel()

	s := NewStore()
	s.MarkReady()

	original := []byte("secret-value")
	err := s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		addr("apps", "db"): {"password": original},
	})
	if err != nil {
		t.Fatalf("ReplaceRepo: %v", err)
	}

	got, err := s.Get(addr("apps", "db"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got["password"]) != string(original) {
		t.Fatalf("Get password = %q", got["password"])
	}

	got["password"][0] = 'X'
	again, err := s.Get(addr("apps", "db"))
	if err != nil {
		t.Fatalf("Get again: %v", err)
	}
	if string(again["password"]) != string(original) {
		t.Fatal("Get must deep-copy bytes so callers cannot mutate the store")
	}

	err = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{})
	if err != nil {
		t.Fatalf("ReplaceRepo empty: %v", err)
	}
	_, err = s.Get(addr("apps", "db"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after clear = %v, want ErrNotFound", err)
	}
}

func TestConflictTwoRepos(t *testing.T) {
	t.Parallel()

	s := NewStore()
	s.MarkReady()

	a := addr("ns", "shared")
	_ = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		a: {"from": []byte("a")},
	})
	_ = s.ReplaceRepo("repo-b", map[address.Address]map[string][]byte{
		a: {"from": []byte("b")},
	})

	_, err := s.Get(a)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("Get conflicting address = %v, want ErrConflict", err)
	}
}

func TestRemoveRepoStopServing(t *testing.T) {
	t.Parallel()

	s := NewStore()
	s.MarkReady()

	a := addr("ns", "gone")
	_ = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		a: {"k": []byte("v")},
	})

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s.RemoveRepo("repo-a", esosopsv1alpha1.RemovalPolicyStopServing, 0, now)

	_, err := s.Get(a)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after StopServing = %v, want ErrNotFound", err)
	}
}

func TestRemoveRepoRetain(t *testing.T) {
	t.Parallel()

	s := NewStore()
	s.MarkReady()

	a := addr("ns", "keep")
	_ = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		a: {"k": []byte("v")},
	})

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s.RemoveRepo("repo-a", esosopsv1alpha1.RemovalPolicyRetain, 0, now)

	got, err := s.Get(a)
	if err != nil {
		t.Fatalf("Get after Retain = %v, want nil", err)
	}
	if string(got["k"]) != "v" {
		t.Fatalf("Get = %q", got["k"])
	}
}

func TestRemoveRepoStopServingAfter(t *testing.T) {
	t.Parallel()

	current := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := newStoreWithClock(func() time.Time { return current })
	s.MarkReady()

	a := addr("ns", "grace")
	_ = s.ReplaceRepo("repo-a", map[address.Address]map[string][]byte{
		a: {"k": []byte("v")},
	})

	removedAt := current
	grace := time.Hour
	s.RemoveRepo("repo-a", esosopsv1alpha1.RemovalPolicyStopServingAfter, grace, removedAt)

	current = removedAt.Add(30 * time.Minute)
	got, err := s.Get(a)
	if err != nil {
		t.Fatalf("Get inside grace = %v, want data", err)
	}
	if string(got["k"]) != "v" {
		t.Fatalf("Get = %q", got["k"])
	}

	current = removedAt.Add(grace + time.Second)
	_, err = s.Get(a)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after grace = %v, want ErrNotFound", err)
	}
}

func TestReplaceRepoAfterRemoveRepoServesAgain(t *testing.T) {
	t.Parallel()

	for _, policy := range []esosopsv1alpha1.RemovalPolicy{
		esosopsv1alpha1.RemovalPolicyStopServingAfter,
		esosopsv1alpha1.RemovalPolicyRetain,
	} {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()

			current := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			s := newStoreWithClock(func() time.Time { return current })
			s.MarkReady()

			a := addr("ns", "recreated")
			secrets := map[address.Address]map[string][]byte{a: {"k": []byte("v")}}
			_ = s.ReplaceRepo("repo-a", secrets)

			s.RemoveRepo("repo-a", policy, time.Hour, current)

			// Recreate the repo CR with the same ID, then let the old grace elapse.
			if err := s.ReplaceRepo("repo-a", secrets); err != nil {
				t.Fatal(err)
			}
			current = current.Add(2 * time.Hour)

			got, err := s.Get(a)
			if err != nil {
				t.Fatalf("Get after recreate + elapsed grace = %v, want data", err)
			}
			if string(got["k"]) != "v" {
				t.Fatalf("Get = %q", got["k"])
			}
		})
	}
}
