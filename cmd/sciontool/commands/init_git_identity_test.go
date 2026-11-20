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

package commands

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigureGlobalUserGitIdentity(t *testing.T) {
	t.Run("writes user.name and user.email when SCION_USER_* env vars are set", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("SCION_USER_NAME", "Gabriel Hodoroaga")
		t.Setenv("SCION_USER_EMAIL", "gabriel@aparaturafiscala.ro")
		t.Setenv("GIT_AUTHOR_NAME", "")
		t.Setenv("GIT_AUTHOR_EMAIL", "")
		t.Setenv("GIT_COMMITTER_NAME", "")
		t.Setenv("GIT_COMMITTER_EMAIL", "")
		t.Setenv("SCION_CREATOR", "")

		if err := configureGlobalUserGitIdentity(home, 0, 0, false); err != nil {
			t.Fatalf("configureGlobalUserGitIdentity: %v", err)
		}

		gitconfig := filepath.Join(home, ".gitconfig")
		if got := gitConfigGet(t, gitconfig, "user.name"); got != "Gabriel Hodoroaga" {
			t.Errorf("user.name = %q, want %q", got, "Gabriel Hodoroaga")
		}
		if got := gitConfigGet(t, gitconfig, "user.email"); got != "gabriel@aparaturafiscala.ro" {
			t.Errorf("user.email = %q, want %q", got, "gabriel@aparaturafiscala.ro")
		}
	})

	t.Run("no-ops when no user identity env vars are set", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("SCION_USER_NAME", "")
		t.Setenv("SCION_USER_EMAIL", "")
		t.Setenv("GIT_AUTHOR_NAME", "")
		t.Setenv("GIT_AUTHOR_EMAIL", "")
		t.Setenv("GIT_COMMITTER_NAME", "")
		t.Setenv("GIT_COMMITTER_EMAIL", "")
		t.Setenv("SCION_CREATOR", "non-email-creator")

		if err := configureGlobalUserGitIdentity(home, 0, 0, false); err != nil {
			t.Fatalf("configureGlobalUserGitIdentity: %v", err)
		}
		if _, err := os.Stat(filepath.Join(home, ".gitconfig")); !os.IsNotExist(err) {
			t.Errorf("expected no .gitconfig created when no user identity env vars are set, got err=%v", err)
		}
	})
}
