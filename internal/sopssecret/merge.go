// Copyright 2026.

package sopssecret

import (
	"encoding/base64"
	"fmt"
)

// mergeTemplateData combines base64 data and stringData maps (stringData wins).
func mergeTemplateData(data, stringData map[string]string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	for k, v := range data {
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("decode data[%q]: %w", k, err)
		}
		out[k] = decoded
	}
	for k, v := range stringData {
		out[k] = []byte(v)
	}
	return out, nil
}
