// Package model defines the domain types and repository interface for the GophKeeper server.
package model

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors returned by the repository and service layers.
var (
	// ErrNotFound is returned when a requested resource does not exist.
	ErrNotFound = errors.New("not found")
	// ErrLoginTaken is returned when a registration is attempted with an already-used login.
	ErrLoginTaken = errors.New("login already taken")
	// ErrInvalidCredentials is returned on authentication failure.
	ErrInvalidCredentials = errors.New("invalid login or password")
	// ErrForbidden is returned when a user attempts to access another user's resource.
	ErrForbidden = errors.New("access forbidden")
)

// SecretType mirrors the proto SecretType enum and the database secret_type enum.
type SecretType string

const (
	// SecretTypeLoginPassword stores a login/password pair.
	SecretTypeLoginPassword SecretType = "login_password"
	// SecretTypeText stores arbitrary text.
	SecretTypeText SecretType = "text"
	// SecretTypeBinary stores arbitrary binary data.
	SecretTypeBinary SecretType = "binary"
	// SecretTypeCard stores bank card details.
	SecretTypeCard SecretType = "card"
)

// User represents a registered GophKeeper account.
type User struct {
	// ID is the UUID primary key assigned by the database.
	ID string
	// Login is the unique username.
	Login string
	// PasswordHash is the bcrypt hash of the user's password.
	PasswordHash string
	// CreatedAt is the registration timestamp.
	CreatedAt time.Time
}

// Secret is the primary data object managed by GophKeeper.
// The server treats Data as an opaque byte slice — encryption is performed client-side.
type Secret struct {
	// ID is the UUID primary key.
	ID string
	// UserID is the owning user's UUID.
	UserID string
	// Type classifies the secret for display and filtering purposes.
	Type SecretType
	// Name is the human-readable label.
	Name string
	// Data is the AES-256-GCM encrypted payload supplied by the client.
	Data []byte
	// Meta is arbitrary plaintext metadata (e.g. website, issuer).
	Meta string
	// Version is incremented on every update to support multi-client sync.
	Version int64
	// UpdatedAt is the server-side timestamp of the last modification.
	UpdatedAt time.Time
	// CreatedAt is the creation timestamp.
	CreatedAt time.Time
}

// Repository defines all persistence operations required by the service layer.
// Implementations must be safe for concurrent use.
type Repository interface {
	// CreateUser persists a new user and returns the assigned UUID.
	CreateUser(ctx context.Context, login, passwordHash string) (string, error)
	// GetUserByLogin retrieves a user by their login name.
	GetUserByLogin(ctx context.Context, login string) (*User, error)

	// CreateSecret persists a new secret and returns the assigned UUID.
	CreateSecret(ctx context.Context, s *Secret) (string, error)
	// GetSecret retrieves a secret by ID.
	GetSecret(ctx context.Context, id string) (*Secret, error)
	// ListSecrets retrieves all secrets for a given user, optionally filtered by type.
	// An empty typeFilter means "all types".
	ListSecrets(ctx context.Context, userID string, typeFilter SecretType) ([]*Secret, error)
	// UpdateSecret replaces the data, meta, and name fields of an existing secret
	// and increments its version.
	UpdateSecret(ctx context.Context, s *Secret) error
	// DeleteSecret permanently removes a secret.
	DeleteSecret(ctx context.Context, id string) error
	// SyncSecrets returns all secrets for a user with version > sinceVersion.
	SyncSecrets(ctx context.Context, userID string, sinceVersion int64) ([]*Secret, error)

	// Ping verifies that the underlying storage is reachable.
	Ping(ctx context.Context) error
	// Close releases all resources held by the repository.
	Close()
}
