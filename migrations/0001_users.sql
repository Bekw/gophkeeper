-- +goose Up
-- users stores registered accounts. Passwords are stored as bcrypt hashes.
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login         TEXT        NOT NULL,
    password_hash TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_login_unique UNIQUE (login)
);

-- +goose Down
DROP TABLE IF EXISTS users;