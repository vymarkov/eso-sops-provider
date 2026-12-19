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

package main

import "testing"

func TestGitWebhookListenEnabled(t *testing.T) {
	t.Parallel()

	disabled := []string{"", "  ", "off", "OFF", "disabled", " Disabled "}
	for _, addr := range disabled {
		if gitWebhookListenEnabled(addr) {
			t.Errorf("gitWebhookListenEnabled(%q) = true, want false", addr)
		}
	}

	enabled := []string{":8080", "127.0.0.1:8080", "0.0.0.0:9090"}
	for _, addr := range enabled {
		if !gitWebhookListenEnabled(addr) {
			t.Errorf("gitWebhookListenEnabled(%q) = false, want true", addr)
		}
	}
}
