package command

import (
	"os"
	"path/filepath"
	"testing"
)

// overrideConfigDir redirects session storage to a temp directory for the duration
// of the test, then restores the original.
func overrideConfigDir(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	orig := os.Getenv("HOME")
	// UserConfigDir on Linux uses $HOME/.config; override both.
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, ".config"))
	t.Cleanup(func() {
		t.Setenv("HOME", orig)
	})
	return tmp
}

func TestSaveAndLoadSession(t *testing.T) {
	overrideConfigDir(t)

	want := &session{Token: "test-jwt", ServerAddr: "localhost:3200"}
	if err := saveSession(want); err != nil {
		t.Fatalf("saveSession: %v", err)
	}

	got, err := loadSession()
	if err != nil {
		t.Fatalf("loadSession: %v", err)
	}

	if got.Token != want.Token {
		t.Errorf("Token = %q, want %q", got.Token, want.Token)
	}
	if got.ServerAddr != want.ServerAddr {
		t.Errorf("ServerAddr = %q, want %q", got.ServerAddr, want.ServerAddr)
	}
}

func TestLoadSessionMissing(t *testing.T) {
	overrideConfigDir(t)

	sess, err := loadSession()
	if err != nil {
		t.Fatalf("loadSession on missing file: %v", err)
	}
	if sess.Token != "" {
		t.Errorf("expected empty token for missing session, got %q", sess.Token)
	}
}

func TestClearSession(t *testing.T) {
	overrideConfigDir(t)

	_ = saveSession(&session{Token: "to-be-cleared"})
	if err := clearSession(); err != nil {
		t.Fatalf("clearSession: %v", err)
	}

	sess, err := loadSession()
	if err != nil {
		t.Fatal(err)
	}
	if sess.Token != "" {
		t.Errorf("expected empty token after clear, got %q", sess.Token)
	}
}

func TestClearSessionIdempotent(t *testing.T) {
	overrideConfigDir(t)

	// Clearing a non-existent session should not error.
	if err := clearSession(); err != nil {
		t.Fatalf("clearSession on missing file: %v", err)
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input  string
		maxLen int
		want   string
	}{
		{"hello", 10, "hello"},
		{"hello world", 5, "hell…"},
		{"", 5, ""},
		{"ab", 2, "ab"},
		{"abc", 2, "a…"},
	}

	for _, tc := range cases {
		got := truncate(tc.input, tc.maxLen)
		if got != tc.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tc.input, tc.maxLen, got, tc.want)
		}
	}
}
