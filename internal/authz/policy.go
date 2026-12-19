// Copyright 2026.

package authz

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
)

// Authorizer evaluates cluster AccessPolicy rules against principals and secret addresses.
type Authorizer struct {
	mu       sync.RWMutex
	policies []compiledPolicy
	ownNS    map[string]bool
}

type compiledPolicy struct {
	subjects  []compiledSubject
	addresses []allowedAddressRule
	repoRefs  []esosopsv1alpha1.RepositoryRef
	repoAny   bool
}

type compiledSubject struct {
	kind     subjectKind
	ns, name string
	bearerID string
}

type subjectKind int

const (
	subjectServiceAccount subjectKind = iota
	subjectNamespace
	subjectBearer
)

type allowedAddressRule struct {
	exactNS, exactName string
	prefix             string
}

// NewAuthorizer builds an Authorizer from in-memory AccessPolicy specs (e.g. CRD objects).
func NewAuthorizer(policies ...esosopsv1alpha1.AccessPolicy) (*Authorizer, error) {
	compiled, err := compileValid(policies)
	if err != nil {
		return nil, err
	}
	return &Authorizer{policies: compiled}, nil
}

// compileValid compiles every policy it can and skips invalid ones, returning the
// compiled set plus a joined error describing each skipped policy.
func compileValid(policies []esosopsv1alpha1.AccessPolicy) ([]compiledPolicy, error) {
	out := make([]compiledPolicy, 0, len(policies))
	var errs []error
	for i := range policies {
		cp, err := compilePolicy(policies[i].Spec)
		if err != nil {
			errs = append(errs, fmt.Errorf("access policy %q skipped: %w", policies[i].Name, err))
			continue
		}
		out = append(out, cp)
	}
	return out, errors.Join(errs...)
}

// SetPolicies atomically replaces all compiled policies. Invalid policies are
// skipped (they grant nothing) and the valid ones are applied, so a single bad
// AccessPolicy cannot freeze revocations. The returned error, if any, lists the
// skipped policies and is informational: the valid set is already in effect.
func (a *Authorizer) SetPolicies(policies []esosopsv1alpha1.AccessPolicy) error {
	compiled, err := compileValid(policies)
	a.mu.Lock()
	a.policies = compiled
	a.mu.Unlock()
	return err
}

// SetOwnNamespaceRepos replaces the repoID -> allowOwnNamespace map. A service
// account may read its own namespace from a repo whose entry is true, without an AccessPolicy.
func (a *Authorizer) SetOwnNamespaceRepos(repos map[string]bool) {
	cp := make(map[string]bool, len(repos))
	maps.Copy(cp, repos)
	a.mu.Lock()
	a.ownNS = cp
	a.mu.Unlock()
}

func compilePolicy(spec esosopsv1alpha1.AccessPolicySpec) (compiledPolicy, error) {
	cp := compiledPolicy{
		repoAny:  len(spec.RepositoryRefs) == 0,
		repoRefs: append([]esosopsv1alpha1.RepositoryRef(nil), spec.RepositoryRefs...),
	}
	for j, sub := range spec.Subjects {
		cs, err := compileSubject(sub)
		if err != nil {
			return compiledPolicy{}, fmt.Errorf("subjects[%d]: %w", j, err)
		}
		cp.subjects = append(cp.subjects, cs)
	}
	for j, aa := range spec.AllowedAddresses {
		rule, err := compileAllowedAddress(aa)
		if err != nil {
			return compiledPolicy{}, fmt.Errorf("allowedAddresses[%d]: %w", j, err)
		}
		cp.addresses = append(cp.addresses, rule)
	}
	return cp, nil
}

// ValidateAccessPolicySubject reports whether exactly one subject selector is set.
func ValidateAccessPolicySubject(sub esosopsv1alpha1.AccessPolicySubject) error {
	n := subjectFieldCount(sub)
	if n != 1 {
		return fmt.Errorf("want exactly one of serviceAccount, namespace, or bearerClientID, got %d", n)
	}
	return nil
}

func subjectFieldCount(sub esosopsv1alpha1.AccessPolicySubject) int {
	n := 0
	if sub.ServiceAccount != nil {
		n++
	}
	if strings.TrimSpace(sub.Namespace) != "" {
		n++
	}
	if strings.TrimSpace(sub.BearerClientID) != "" {
		n++
	}
	return n
}

func compileSubject(sub esosopsv1alpha1.AccessPolicySubject) (compiledSubject, error) {
	if err := ValidateAccessPolicySubject(sub); err != nil {
		return compiledSubject{}, err
	}
	switch {
	case sub.ServiceAccount != nil:
		if sub.ServiceAccount.Namespace == "" || sub.ServiceAccount.Name == "" {
			return compiledSubject{}, fmt.Errorf("serviceAccount namespace and name are required")
		}
		return compiledSubject{
			kind: subjectServiceAccount,
			ns:   sub.ServiceAccount.Namespace,
			name: sub.ServiceAccount.Name,
		}, nil
	case strings.TrimSpace(sub.Namespace) != "":
		return compiledSubject{kind: subjectNamespace, ns: sub.Namespace}, nil
	default:
		return compiledSubject{kind: subjectBearer, bearerID: sub.BearerClientID}, nil
	}
}

func compileAllowedAddress(aa esosopsv1alpha1.AllowedAddress) (allowedAddressRule, error) {
	hasExact := strings.TrimSpace(aa.Exact) != ""
	hasPrefix := strings.TrimSpace(aa.Prefix) != ""
	if hasExact == hasPrefix {
		return allowedAddressRule{}, fmt.Errorf("want exactly one of exact or prefix")
	}
	if hasExact {
		ns, name, err := address.Parse(aa.Exact)
		if err != nil {
			return allowedAddressRule{}, err
		}
		return allowedAddressRule{exactNS: ns, exactName: name}, nil
	}
	prefix := strings.TrimSpace(aa.Prefix)
	if prefix == "" {
		return allowedAddressRule{}, fmt.Errorf("prefix must be non-empty")
	}
	return allowedAddressRule{prefix: prefix}, nil
}

// Allow returns true when any compiled policy permits principal to read addr from repoID.
func (a *Authorizer) Allow(principal authn.Principal, addr address.Address, repoID string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, p := range a.policies {
		if !policyMatchesRepo(p, repoID) {
			continue
		}
		if !policyMatchesPrincipal(p, principal) {
			continue
		}
		if policyMatchesAddress(p, addr) {
			return true
		}
	}
	if sa, ok := principal.(authn.ServiceAccount); ok && a.ownNS[repoID] && addr.Namespace == sa.Namespace {
		return true
	}
	return false
}

// MayRead reports whether principal could read addr from at least one repository.
// The secrets API uses it before revealing that an address is missing or in
// conflict, so a client cannot probe which addresses exist in other namespaces.
func (a *Authorizer) MayRead(principal authn.Principal, addr address.Address) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, p := range a.policies {
		if policyMatchesPrincipal(p, principal) && policyMatchesAddress(p, addr) {
			return true
		}
	}
	if sa, ok := principal.(authn.ServiceAccount); ok && addr.Namespace == sa.Namespace {
		for _, allow := range a.ownNS {
			if allow {
				return true
			}
		}
	}
	return false
}

func policyMatchesRepo(p compiledPolicy, repoID string) bool {
	if p.repoAny {
		return true
	}
	for _, ref := range p.repoRefs {
		if repositoryRefMatches(repoID, ref) {
			return true
		}
	}
	return false
}

// RepositoryRefMatches reports whether repoID identifies the given repository reference.
// Cluster-scoped repos use repoID "cluster/<name>" or bare "<name>"; namespaced repos use "<namespace>/<name>".
func RepositoryRefMatches(repoID string, ref esosopsv1alpha1.RepositoryRef) bool {
	return repositoryRefMatches(repoID, ref)
}

func repositoryRefMatches(repoID string, ref esosopsv1alpha1.RepositoryRef) bool {
	if ref.Namespace == "" {
		return repoID == ref.Name || repoID == "cluster/"+ref.Name
	}
	want := ref.Namespace + "/" + ref.Name
	return repoID == want
}

func policyMatchesPrincipal(p compiledPolicy, principal authn.Principal) bool {
	for _, sub := range p.subjects {
		if subjectMatches(sub, principal) {
			return true
		}
	}
	return false
}

func subjectMatches(sub compiledSubject, principal authn.Principal) bool {
	switch sub.kind {
	case subjectBearer:
		b, ok := principal.(authn.BearerClient)
		return ok && b.ID == sub.bearerID
	case subjectNamespace:
		sa, ok := principal.(authn.ServiceAccount)
		return ok && sa.Namespace == sub.ns
	case subjectServiceAccount:
		sa, ok := principal.(authn.ServiceAccount)
		return ok && sa.Namespace == sub.ns && sa.Name == sub.name
	default:
		return false
	}
}

func policyMatchesAddress(p compiledPolicy, addr address.Address) bool {
	for _, rule := range p.addresses {
		if addressMatches(rule, addr) {
			return true
		}
	}
	return false
}

func addressMatches(rule allowedAddressRule, addr address.Address) bool {
	if rule.exactNS != "" {
		return addr.Namespace == rule.exactNS && addr.Name == rule.exactName
	}
	// Prefix rules match against the full address string namespace/name via HasPrefix.
	// Use a trailing slash (e.g. team/) to grant all secrets in namespace team; bare team
	// matches team/<name> only (next rune after the prefix must be '/').
	full := addr.String()
	prefix := rule.prefix
	if !strings.HasPrefix(full, prefix) {
		return false
	}
	if len(full) == len(prefix) {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return true
	}
	return full[len(prefix)] == '/'
}
