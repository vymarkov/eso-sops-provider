// Copyright 2026.

package address

import (
	"errors"
	"fmt"
	"strings"
)

// Address identifies a secret template as namespace/name.
type Address struct {
	Namespace string
	Name      string
}

// Parse splits s on exactly one "/" into namespace and name.
func Parse(s string) (namespace, name string, err error) {
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("address %q: want exactly one '/'", s)
	}
	namespace, name = parts[0], parts[1]
	if namespace == "" || name == "" {
		return "", "", errors.New("address: namespace and name must be non-empty")
	}
	return namespace, name, nil
}

// FromParts builds an Address from namespace and name.
func FromParts(namespace, name string) Address {
	return Address{Namespace: namespace, Name: name}
}

// String returns the canonical address form namespace/name.
func (a Address) String() string {
	return a.Namespace + "/" + a.Name
}
