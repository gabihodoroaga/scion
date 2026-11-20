// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hub

import (
	"context"
	"testing"

	"github.com/GoogleCloudPlatform/scion/pkg/api"
	"github.com/GoogleCloudPlatform/scion/pkg/store"
)

func TestInjectOwnerGitIdentityEnv_UsesOwnerAndPreservesOverrides(t *testing.T) {
	ctx := context.Background()
	d, st := newEnvScopeDispatcher(t, "UNUSED_KEY", nil)

	user := &store.User{
		ID:          "user-gabriel",
		Email:       "gabriel@aparaturafiscala.ro",
		DisplayName: "Gabriel Hodoroaga",
		Role:        store.UserRoleAdmin,
		Status:      store.UserStatusActive,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	t.Run("resolves OwnerID display name and email", func(t *testing.T) {
		env := map[string]string{}
		var cls map[string]api.EnvKind
		agent := &store.Agent{
			ID:      "agent-1",
			OwnerID: user.ID,
		}
		d.injectOwnerGitIdentityEnv(ctx, agent, env, &cls)

		want := map[string]string{
			"SCION_USER_EMAIL":    "gabriel@aparaturafiscala.ro",
			"SCION_USER_NAME":     "Gabriel Hodoroaga",
			"GIT_AUTHOR_NAME":     "Gabriel Hodoroaga",
			"GIT_AUTHOR_EMAIL":    "gabriel@aparaturafiscala.ro",
			"GIT_COMMITTER_NAME":  "Gabriel Hodoroaga",
			"GIT_COMMITTER_EMAIL": "gabriel@aparaturafiscala.ro",
		}
		for k, w := range want {
			if got := env[k]; got != w {
				t.Errorf("%s = %q, want %q", k, got, w)
			}
			if cls[k] != api.EnvKindPlain {
				t.Errorf("cls[%s] = %v, want %v", k, cls[k], api.EnvKindPlain)
			}
		}
	})

	t.Run("falls back to Ancestry[0] when OwnerID is empty and preserves explicit overrides", func(t *testing.T) {
		env := map[string]string{
			"GIT_AUTHOR_NAME": "Custom Author",
		}
		var cls map[string]api.EnvKind
		agent := &store.Agent{
			ID:       "sub-agent-2",
			Ancestry: []string{user.ID, "parent-agent"},
		}
		d.injectOwnerGitIdentityEnv(ctx, agent, env, &cls)

		if got := env["GIT_AUTHOR_NAME"]; got != "Custom Author" {
			t.Errorf("GIT_AUTHOR_NAME = %q, want Custom Author (explicit override must win)", got)
		}
		if got := env["GIT_AUTHOR_EMAIL"]; got != "gabriel@aparaturafiscala.ro" {
			t.Errorf("GIT_AUTHOR_EMAIL = %q, want gabriel@aparaturafiscala.ro", got)
		}
		if got := env["SCION_USER_NAME"]; got != "Gabriel Hodoroaga" {
			t.Errorf("SCION_USER_NAME = %q, want Gabriel Hodoroaga", got)
		}
	})
}
