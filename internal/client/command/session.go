// Package command contains all Cobra CLI command definitions for the GophKeeper client.
//
// Session management: the JWT token is stored in a JSON file in the OS user config
// directory so users do not need to re-authenticate on every command.
package command

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// sessionFileName is the name of the file that stores the JWT token.
	sessionFileName = "session.json"
	// appDirName is the subdirectory inside os.UserConfigDir() used by GophKeeper.
	appDirName = "gophkeeper"
)

// session holds the persisted client session data.
type session struct {
	// Token is the JWT returned by the server after login/register.
	Token string `json:"token"`
	// ServerAddr is the address of the server this session belongs to.
	ServerAddr string `json:"server_addr"`
	// MasterPassword is NOT stored — it must be supplied on each command.
}

// sessionPath returns the full path to the session file.
func sessionPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("session: user config dir: %w", err)
	}
	return filepath.Join(dir, appDirName, sessionFileName), nil
}

// saveSession persists the session to disk.
func saveSession(s *session) error {
	path, err := sessionPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("session: mkdir: %w", err)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("session: marshal: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("session: write: %w", err)
	}
	return nil
}

// loadSession reads the persisted session from disk.
// Returns an empty session (not an error) when no session file exists.
func loadSession() (*session, error) {
	path, err := sessionPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &session{}, nil
		}
		return nil, fmt.Errorf("session: read: %w", err)
	}
	s := &session{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("session: unmarshal: %w", err)
	}
	return s, nil
}

// clearSession removes the session file.
func clearSession() error {
	path, err := sessionPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("session: remove: %w", err)
	}
	return nil
}
