package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/Bekw/gophkeeper/internal/server/model"
)

// SecretService handles CRUD and synchronisation for secrets.
type SecretService struct {
	repo model.Repository
}

// NewSecretService creates a SecretService backed by the given repository.
func NewSecretService(repo model.Repository) *SecretService {
	return &SecretService{repo: repo}
}

// Create validates the input and persists a new secret, returning its UUID.
func (s *SecretService) Create(ctx context.Context, secret *model.Secret) (string, error) {
	if secret.UserID == "" {
		return "", fmt.Errorf("secret: user ID is required")
	}
	if len(secret.Data) == 0 {
		return "", fmt.Errorf("secret: data must not be empty")
	}
	if secret.Type == "" {
		return "", fmt.Errorf("secret: type is required")
	}

	id, err := s.repo.CreateSecret(ctx, secret)
	if err != nil {
		return "", fmt.Errorf("secret: create: %w", err)
	}
	return id, nil
}

// Get retrieves a secret by ID, verifying that it belongs to userID.
func (s *SecretService) Get(ctx context.Context, id, userID string) (*model.Secret, error) {
	secret, err := s.repo.GetSecret(ctx, id)
	if err != nil {
		return nil, err
	}
	if secret.UserID != userID {
		return nil, model.ErrForbidden
	}
	return secret, nil
}

// List returns all secrets for userID, optionally filtered by type.
func (s *SecretService) List(ctx context.Context, userID string, typeFilter model.SecretType) ([]*model.Secret, error) {
	return s.repo.ListSecrets(ctx, userID, typeFilter)
}

// Update verifies ownership, then replaces data/name/meta and increments version.
func (s *SecretService) Update(ctx context.Context, secret *model.Secret) error {
	existing, err := s.repo.GetSecret(ctx, secret.ID)
	if err != nil {
		return err
	}
	if existing.UserID != secret.UserID {
		return model.ErrForbidden
	}
	if len(secret.Data) == 0 {
		return fmt.Errorf("secret: data must not be empty")
	}
	return s.repo.UpdateSecret(ctx, secret)
}

// Delete verifies ownership and permanently removes the secret.
func (s *SecretService) Delete(ctx context.Context, id, userID string) error {
	existing, err := s.repo.GetSecret(ctx, id)
	if err != nil {
		if errors.Is(err, model.ErrNotFound) {
			return model.ErrNotFound
		}
		return err
	}
	if existing.UserID != userID {
		return model.ErrForbidden
	}
	return s.repo.DeleteSecret(ctx, id)
}

// Sync returns all secrets for userID with version > sinceVersion.
// It also returns the maximum version among the returned secrets for cursor tracking.
func (s *SecretService) Sync(ctx context.Context, userID string, sinceVersion int64) ([]*model.Secret, int64, error) {
	secrets, err := s.repo.SyncSecrets(ctx, userID, sinceVersion)
	if err != nil {
		return nil, 0, fmt.Errorf("secret: sync: %w", err)
	}

	var maxVersion int64
	for _, sec := range secrets {
		if sec.Version > maxVersion {
			maxVersion = sec.Version
		}
	}
	return secrets, maxVersion, nil
}
