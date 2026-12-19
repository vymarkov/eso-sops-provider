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
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// RemovalPolicy controls behavior when a repository CR is deleted or disabled.
// +kubebuilder:validation:Enum=StopServing;StopServingAfter;Retain
type RemovalPolicy string

const (
	RemovalPolicyStopServing      RemovalPolicy = "StopServing"
	RemovalPolicyStopServingAfter RemovalPolicy = "StopServingAfter"
	RemovalPolicyRetain           RemovalPolicy = "Retain"
)

// ValidateRemovalPolicy reports whether p is empty or a known RemovalPolicy value.
func ValidateRemovalPolicy(p RemovalPolicy) error {
	switch p {
	case "", RemovalPolicyStopServing, RemovalPolicyStopServingAfter, RemovalPolicyRetain:
		return nil
	default:
		return fmt.Errorf("unknown removalPolicy %q", p)
	}
}

// SecretKeyRef references a key in a Kubernetes Secret.
type SecretKeyRef struct {
	// Name of the Secret.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Key within the Secret. When omitted, the implementation chooses a sensible default.
	// +optional
	Key string `json:"key,omitempty"`
}

// WebhookSpec configures Git push webhook routing for a repository.
type WebhookSpec struct {
	// PathID is the HTTP path segment that identifies this repository on the webhook listener.
	// +kubebuilder:validation:MinLength=1
	PathID string `json:"pathID"`

	// SecretRef references the signing secret used to verify webhook payloads.
	SecretRef SecretKeyRef `json:"secretRef"`
}

// GitRepositoryCommonSpec is shared by cluster- and namespaced Git repository CRs.
type GitRepositoryCommonSpec struct {
	// URL is the HTTPS Git remote URL (http:// only on a ClusterGitRepository with allowInsecureHTTP).
	// +kubebuilder:validation:MinLength=1
	URL string `json:"url"`

	// Branch is the Git branch to track.
	// +kubebuilder:validation:MinLength=1
	Branch string `json:"branch"`

	// Path optionally limits the repository walk to files under this path prefix.
	// +optional
	Path string `json:"path,omitempty"`

	// GitTokenSecretRef references the HTTPS token for cloning the repository.
	GitTokenSecretRef SecretKeyRef `json:"gitTokenSecretRef"`

	// AgeKeySecretRef references the age private key material used for SOPS decryption.
	AgeKeySecretRef SecretKeyRef `json:"ageKeySecretRef"`

	// PollInterval controls how often the operator polls Git when webhooks are not used.
	// +kubebuilder:default:="1m"
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+h)?([0-9]+m)?([0-9]+(\.[0-9]+)?s)?$`
	// +kubebuilder:validation:XValidation:rule="self == \"\" || duration(self) >= duration('10s')",message="pollInterval must be at least 10s"
	PollInterval metav1.Duration `json:"pollInterval,omitempty"`

	// Webhook optionally configures push-triggered refresh for this repository.
	// +optional
	Webhook *WebhookSpec `json:"webhook,omitempty"`

	// RemovalPolicy defines snapshot behavior when the repository is deleted or disabled.
	// +kubebuilder:validation:Enum=StopServing;StopServingAfter;Retain
	// +kubebuilder:default=StopServing
	RemovalPolicy RemovalPolicy `json:"removalPolicy,omitempty"`

	// RemovalGracePeriod is honored when RemovalPolicy is StopServingAfter.
	// +optional
	RemovalGracePeriod metav1.Duration `json:"removalGracePeriod,omitempty"`
}

// ValidatePollInterval mirrors the CRD CEL rule for pollInterval minimum duration.
func ValidatePollInterval(d metav1.Duration) error {
	if d.Duration == 0 {
		return nil
	}
	if d.Duration < 10*time.Second {
		return fmt.Errorf("pollInterval must be at least 10s")
	}
	return nil
}

func setGitRepositoryCommonDefaults(spec *GitRepositoryCommonSpec) {
	if spec.RemovalPolicy == "" {
		spec.RemovalPolicy = RemovalPolicyStopServing
	}
	if spec.PollInterval.Duration == 0 {
		spec.PollInterval = metav1.Duration{Duration: time.Minute}
	}
}

// RepositoryStatus is reported by Git repository CRs.
type RepositoryStatus struct {
	// Ready is true after the first successful sync for this repository.
	Ready bool `json:"ready,omitempty"`

	// LastSyncTime is the timestamp of the last successful sync.
	// +optional
	LastSyncTime metav1.Time `json:"lastSyncTime,omitempty"`

	// LastSyncError holds the message from the most recent failed sync attempt.
	// +optional
	LastSyncError string `json:"lastSyncError,omitempty"`

	// ConflictAddresses lists addresses claimed by more than one repository source.
	// +optional
	ConflictAddresses []string `json:"conflictAddresses,omitempty"`
}
