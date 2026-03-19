// Package repository provides the PostgreSQL-backed implementation of model.Repository.
package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Bekw/gophkeeper/internal/server/model"
)

// pgErrUniqueViolation is the PostgreSQL error code for unique constraint violations.
const pgErrUniqueViolation = "23505"

// PgRepository is the PostgreSQL implementation of model.Repository.
type PgRepository struct {
	pool *pgxpool.Pool
}

// New opens a pgxpool connection to the given DSN and returns a PgRepository.
// The caller is responsible for calling Close when done.
func New(ctx context.Context, dsn string) (*PgRepository, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("repository: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("repository: ping: %w", err)
	}
	return &PgRepository{pool: pool}, nil
}

// Ping implements model.Repository.
func (r *PgRepository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

// Close implements model.Repository.
func (r *PgRepository) Close() {
	r.pool.Close()
}

// CreateUser implements model.Repository.
func (r *PgRepository) CreateUser(ctx context.Context, login, passwordHash string) (string, error) {
	const q = `
		INSERT INTO users (login, password_hash)
		VALUES ($1, $2)
		RETURNING id`

	var id string
	err := r.pool.QueryRow(ctx, q, login, passwordHash).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == pgErrUniqueViolation {
			return "", model.ErrLoginTaken
		}
		return "", fmt.Errorf("repository: create user: %w", err)
	}
	return id, nil
}

// GetUserByLogin implements model.Repository.
func (r *PgRepository) GetUserByLogin(ctx context.Context, login string) (*model.User, error) {
	const q = `
		SELECT id, login, password_hash, created_at
		FROM users
		WHERE login = $1`

	row := r.pool.QueryRow(ctx, q, login)
	u := &model.User{}
	err := row.Scan(&u.ID, &u.Login, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("repository: get user: %w", err)
	}
	return u, nil
}

// CreateSecret implements model.Repository.
func (r *PgRepository) CreateSecret(ctx context.Context, s *model.Secret) (string, error) {
	const q = `
		INSERT INTO secrets (user_id, type, name, data, meta)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id`

	var id string
	err := r.pool.QueryRow(ctx, q,
		s.UserID, string(s.Type), s.Name, s.Data, s.Meta,
	).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("repository: create secret: %w", err)
	}
	return id, nil
}

// GetSecret implements model.Repository.
func (r *PgRepository) GetSecret(ctx context.Context, id string) (*model.Secret, error) {
	const q = `
		SELECT id, user_id, type, name, data, meta, version, updated_at, created_at
		FROM secrets
		WHERE id = $1`

	s := &model.Secret{}
	var sType string
	err := r.pool.QueryRow(ctx, q, id).Scan(
		&s.ID, &s.UserID, &sType, &s.Name, &s.Data, &s.Meta,
		&s.Version, &s.UpdatedAt, &s.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, model.ErrNotFound
		}
		return nil, fmt.Errorf("repository: get secret: %w", err)
	}
	s.Type = model.SecretType(sType)
	return s, nil
}

// ListSecrets implements model.Repository.
func (r *PgRepository) ListSecrets(ctx context.Context, userID string, typeFilter model.SecretType) ([]*model.Secret, error) {
	var (
		rows pgx.Rows
		err  error
	)

	if typeFilter == "" {
		const q = `
			SELECT id, user_id, type, name, data, meta, version, updated_at, created_at
			FROM secrets
			WHERE user_id = $1
			ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, userID)
	} else {
		const q = `
			SELECT id, user_id, type, name, data, meta, version, updated_at, created_at
			FROM secrets
			WHERE user_id = $1 AND type = $2
			ORDER BY created_at DESC`
		rows, err = r.pool.Query(ctx, q, userID, string(typeFilter))
	}
	if err != nil {
		return nil, fmt.Errorf("repository: list secrets: %w", err)
	}
	defer rows.Close()

	return scanSecrets(rows)
}

// UpdateSecret implements model.Repository.
// It increments version and refreshes updated_at atomically.
func (r *PgRepository) UpdateSecret(ctx context.Context, s *model.Secret) error {
	const q = `
		UPDATE secrets
		SET name = $1, data = $2, meta = $3,
		    version = version + 1,
		    updated_at = $4
		WHERE id = $5 AND user_id = $6`

	tag, err := r.pool.Exec(ctx, q,
		s.Name, s.Data, s.Meta, time.Now().UTC(), s.ID, s.UserID,
	)
	if err != nil {
		return fmt.Errorf("repository: update secret: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return model.ErrNotFound
	}
	return nil
}

// DeleteSecret implements model.Repository.
func (r *PgRepository) DeleteSecret(ctx context.Context, id string) error {
	const q = `DELETE FROM secrets WHERE id = $1`
	tag, err := r.pool.Exec(ctx, q, id)
	if err != nil {
		return fmt.Errorf("repository: delete secret: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return model.ErrNotFound
	}
	return nil
}

// SyncSecrets implements model.Repository.
func (r *PgRepository) SyncSecrets(ctx context.Context, userID string, sinceVersion int64) ([]*model.Secret, error) {
	const q = `
		SELECT id, user_id, type, name, data, meta, version, updated_at, created_at
		FROM secrets
		WHERE user_id = $1 AND version > $2
		ORDER BY version ASC`

	rows, err := r.pool.Query(ctx, q, userID, sinceVersion)
	if err != nil {
		return nil, fmt.Errorf("repository: sync secrets: %w", err)
	}
	defer rows.Close()

	return scanSecrets(rows)
}

// scanSecrets is a helper that scans a rows result into a []*model.Secret slice.
func scanSecrets(rows pgx.Rows) ([]*model.Secret, error) {
	var secrets []*model.Secret
	for rows.Next() {
		s := &model.Secret{}
		var sType string
		if err := rows.Scan(
			&s.ID, &s.UserID, &sType, &s.Name, &s.Data, &s.Meta,
			&s.Version, &s.UpdatedAt, &s.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("repository: scan secret: %w", err)
		}
		s.Type = model.SecretType(sType)
		secrets = append(secrets, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate secrets: %w", err)
	}
	return secrets, nil
}
