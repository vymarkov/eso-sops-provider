/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// AccessPolicySpec defines who may read which secret addresses from which repositories.
//
// Cross-field validation (e.g. each subject sets exactly one of ServiceAccount, Namespace,
// or BearerClientID) is deferred to Task 5 AuthZ / validating webhook.
type AccessPolicySpec struct {
	// Subjects identify clients permitted by this policy.
	// +kubebuilder:validation:MinItems=1
	Subjects []AccessPolicySubject `json:"subjects"`

	// AllowedAddresses lists exact namespace/name pairs and/or prefix rules on the full address string.
	// +kubebuilder:validation:MinItems=1
	AllowedAddresses []AllowedAddress `json:"allowedAddresses"`

	// RepositoryRefs optionally limits this policy to specific cluster or namespaced repositories.
	// +optional
	RepositoryRefs []RepositoryRef `json:"repositoryRefs,omitempty"`
}

// AccessPolicySubject identifies a TokenReview service account, all service accounts in a namespace, or a bearer client.
// At least one of ServiceAccount, Namespace, or BearerClientID should be set.
type AccessPolicySubject struct {
	// ServiceAccount matches a single Kubernetes service account.
	// +optional
	ServiceAccount *ServiceAccountSubject `json:"serviceAccount,omitempty"`

	// Namespace matches all service accounts in the given namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// BearerClientID matches a configured external bearer client ID.
	// +optional
	BearerClientID string `json:"bearerClientID,omitempty"`
}

// ServiceAccountSubject references a Kubernetes ServiceAccount.
type ServiceAccountSubject struct {
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`

	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// AllowedAddress grants access by exact namespace/name or by prefix on that canonical address string.
type AllowedAddress struct {
	// Exact matches a single secret address in namespace/name form.
	// +optional
	Exact string `json:"exact,omitempty"`

	// Prefix matches when the full address string namespace/name has this prefix (strings.HasPrefix).
	// A trailing slash scopes to one namespace segment (e.g. team/ matches team/<any-name> but not team-evil/<name>).
	// Without a trailing slash, the rune after the prefix must be '/' (e.g. team matches team/x but not team-evil/x).
	// +optional
	Prefix string `json:"prefix,omitempty"`
}

// RepositoryRef references a ClusterGitRepository or namespaced GitRepository.
type RepositoryRef struct {
	// Name of the ClusterGitRepository or GitRepository.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Namespace of the GitRepository. Omitted for cluster-scoped ClusterGitRepository.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// AccessPolicyStatus defines the observed state of AccessPolicy.
type AccessPolicyStatus struct{}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster

// AccessPolicy grants read access to secret addresses served from Git repositories.
type AccessPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AccessPolicySpec   `json:"spec,omitempty"`
	Status AccessPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AccessPolicyList contains a list of AccessPolicy.
type AccessPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AccessPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AccessPolicy{}, &AccessPolicyList{})
}
