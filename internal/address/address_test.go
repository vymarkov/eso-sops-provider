package address

import (
	"testing"
)

func TestParseAddress(t *testing.T) {
	t.Parallel()

	ns, name, err := Parse("my-ns/my-secret")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ns != "my-ns" || name != "my-secret" {
		t.Fatalf("Parse = %q, %q; want my-ns, my-secret", ns, name)
	}

	cases := []string{
		"",
		"nonamespace",
		"a/b/c",
		"/only-name",
		"only-ns/",
		"//",
	}
	for _, s := range cases {
		if _, _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q): want error", s)
		}
	}
}
