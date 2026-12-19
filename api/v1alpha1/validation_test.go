package v1alpha1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func TestValidateRemovalPolicy_acceptsKnownValues(t *testing.T) {
	t.Parallel()

	for _, p := range []RemovalPolicy{
		RemovalPolicyStopServing,
		RemovalPolicyStopServingAfter,
		RemovalPolicyRetain,
	} {
		if err := ValidateRemovalPolicy(p); err != nil {
			t.Errorf("ValidateRemovalPolicy(%q) = %v, want nil", p, err)
		}
	}
}

func TestValidateRemovalPolicy_rejectsUnknown(t *testing.T) {
	t.Parallel()

	if err := ValidateRemovalPolicy(RemovalPolicy("NotARealPolicy")); err == nil {
		t.Fatal("ValidateRemovalPolicy: expected error for unknown enum value")
	}
}

func TestDefaultRemovalPolicy_isStopServing(t *testing.T) {
	t.Parallel()

	var cgr ClusterGitRepository
	SetClusterGitRepositoryDefaults(&cgr)
	if cgr.Spec.RemovalPolicy != RemovalPolicyStopServing {
		t.Fatalf("ClusterGitRepository default RemovalPolicy = %q, want %q", cgr.Spec.RemovalPolicy, RemovalPolicyStopServing)
	}

	var gr GitRepository
	SetGitRepositoryDefaults(&gr)
	if gr.Spec.RemovalPolicy != RemovalPolicyStopServing {
		t.Fatalf("GitRepository default RemovalPolicy = %q, want %q", gr.Spec.RemovalPolicy, RemovalPolicyStopServing)
	}
}

func TestDefaultPollInterval_isOneMinute(t *testing.T) {
	t.Parallel()

	var cgr ClusterGitRepository
	SetClusterGitRepositoryDefaults(&cgr)
	if cgr.Spec.PollInterval.Duration != time.Minute {
		t.Fatalf("ClusterGitRepository default PollInterval = %v, want 1m", cgr.Spec.PollInterval.Duration)
	}

	var gr GitRepository
	SetGitRepositoryDefaults(&gr)
	if gr.Spec.PollInterval.Duration != time.Minute {
		t.Fatalf("GitRepository default PollInterval = %v, want 1m", gr.Spec.PollInterval.Duration)
	}
}

func TestValidatePollInterval_enforcesMinimum(t *testing.T) {
	t.Parallel()

	if err := ValidatePollInterval(metav1.Duration{Duration: 5 * time.Second}); err == nil {
		t.Fatal("ValidatePollInterval(5s): expected error")
	}
	if err := ValidatePollInterval(metav1.Duration{Duration: 10 * time.Second}); err != nil {
		t.Fatalf("ValidatePollInterval(10s) = %v, want nil", err)
	}
	if err := ValidatePollInterval(metav1.Duration{}); err != nil {
		t.Fatalf("ValidatePollInterval(empty) = %v, want nil (uses default)", err)
	}
}

func TestClusterGitRepositoryCRD_pollIntervalSchema(t *testing.T) {
	prop := crdSpecProperty(t, "eso-sops-provider.vymarkov.github.io_clustergitrepositories.yaml", "pollInterval")

	if prop.Default == nil || prop.Default.Raw == nil {
		t.Fatal("pollInterval: expected default in CRD schema")
	}
	if got := string(prop.Default.Raw); got != `"1m"` {
		t.Fatalf("pollInterval default = %s, want \"1m\"", got)
	}

	if len(prop.XValidations) == 0 {
		t.Fatal("pollInterval: expected x-kubernetes-validations (CEL min 10s)")
	}
	found := false
	for _, v := range prop.XValidations {
		if strings.Contains(v.Rule, "duration('10s')") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("pollInterval CEL validations = %#v, want rule containing duration('10s')", prop.XValidations)
	}
}

func TestClusterGitRepository_defaultAllowOwnNamespace_isFalse(t *testing.T) {
	t.Parallel()

	var cgr ClusterGitRepository
	SetClusterGitRepositoryDefaults(&cgr)
	if cgr.Spec.AllowOwnNamespace {
		t.Fatal("ClusterGitRepository default AllowOwnNamespace = true, want false")
	}
}

func TestClusterGitRepositoryCRD_allowOwnNamespaceDefaultFalse(t *testing.T) {
	prop := crdSpecProperty(t, "eso-sops-provider.vymarkov.github.io_clustergitrepositories.yaml", "allowOwnNamespace")

	if prop.Default == nil || prop.Default.Raw == nil {
		t.Fatal("allowOwnNamespace: expected default in CRD schema")
	}
	if string(prop.Default.Raw) != "false" {
		t.Fatalf("allowOwnNamespace default = %s, want false", string(prop.Default.Raw))
	}
}

func TestClusterGitRepositoryCRD_removalPolicySchema(t *testing.T) {
	prop := crdSpecProperty(t, "eso-sops-provider.vymarkov.github.io_clustergitrepositories.yaml", "removalPolicy")

	if prop.Default == nil || prop.Default.Raw == nil {
		t.Fatal("removalPolicy: expected default in CRD schema")
	}
	if string(prop.Default.Raw) != `"StopServing"` {
		t.Fatalf("removalPolicy default = %s, want \"StopServing\"", string(prop.Default.Raw))
	}

	if len(prop.Enum) != 3 {
		t.Fatalf("removalPolicy enum length = %d, want 3", len(prop.Enum))
	}
}

func crdSpecProperty(t *testing.T, crdFile, field string) apiextensionsv1.JSONSchemaProps {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	crdPath := filepath.Join(filepath.Dir(thisFile), "..", "..", "config", "crd", "bases", crdFile)
	data, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatalf("read CRD %s: %v", crdPath, err)
	}

	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatalf("unmarshal CRD: %v", err)
	}

	if len(crd.Spec.Versions) == 0 {
		t.Fatal("CRD has no versions")
	}
	schema := crd.Spec.Versions[0].Schema
	if schema == nil || schema.OpenAPIV3Schema == nil {
		t.Fatal("CRD version has no openAPIV3Schema")
	}

	specSchema, ok := schema.OpenAPIV3Schema.Properties["spec"]
	if !ok {
		t.Fatal("openAPIV3Schema missing spec")
	}
	prop, ok := specSchema.Properties[field]
	if !ok {
		t.Fatalf("spec missing property %q", field)
	}
	return prop
}

func TestRepositoryCRDs_requireHTTPS(t *testing.T) {
	t.Parallel()
	for _, f := range []string{
		"eso-sops-provider.vymarkov.github.io_clustergitrepositories.yaml",
		"eso-sops-provider.vymarkov.github.io_gitrepositories.yaml",
	} {
		_, file, _, _ := runtime.Caller(0)
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "config", "crd", "bases", f))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "self.url.startsWith('https://')") {
			t.Errorf("%s: missing https:// validation rule", f)
		}
	}
}
