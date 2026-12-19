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

// SetClusterGitRepositoryDefaults applies API defaults to a ClusterGitRepository.
func SetClusterGitRepositoryDefaults(repo *ClusterGitRepository) {
	if repo == nil {
		return
	}
	setGitRepositoryCommonDefaults(&repo.Spec.GitRepositoryCommonSpec)
}

// ClusterGitRepositorySpec defines the desired state of a cluster-scoped Git repository source.
// +kubebuilder:validation:XValidation:rule="self.url.startsWith('https://') || (has(self.allowInsecureHTTP) && self.allowInsecureHTTP && self.url.startsWith('http://'))",message="url must start with https:// (http:// only with allowInsecureHTTP: true)"
type ClusterGitRepositorySpec struct {
	GitRepositoryCommonSpec `json:",inline"`

	// AllowInsecureHTTP permits an http:// url, which sends the Git token in clear text.
	// For tests and trusted in-cluster Git servers only (default false).
	// +optional
	AllowInsecureHTTP bool `json:"allowInsecureHTTP,omitempty"`

	// AllowOwnNamespace permits TokenReview clients to read secrets in their own namespace
	// from this cluster repository without an AccessPolicy (default false).
	// +kubebuilder:default=false
	AllowOwnNamespace bool `json:"allowOwnNamespace,omitempty"`
}

// ClusterGitRepositoryStatus defines the observed state of ClusterGitRepository.
type ClusterGitRepositoryStatus struct {
	RepositoryStatus `json:",inline"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Ready",type=boolean,JSONPath=`.status.ready`
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.spec.url`

// ClusterGitRepository is a cluster-scoped Git source for SopsSecret templates.
type ClusterGitRepository struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClusterGitRepositorySpec   `json:"spec,omitempty"`
	Status ClusterGitRepositoryStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ClusterGitRepositoryList contains a list of ClusterGitRepository.
type ClusterGitRepositoryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterGitRepository `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ClusterGitRepository{}, &ClusterGitRepositoryList{})
}
