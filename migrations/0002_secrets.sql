-- +goose Up
-- secret_type mirrors the proto SecretType enum values.
CREATE TYPE secret_type AS ENUM (
    'login_password',
    'text',
    'binary',
    'card'
);

-- secrets is the central table for all user data.
-- The server never sees plaintext: data is an AES-256-GCM ciphertext
-- produced by the client before transmission.
CREATE TABLE IF NOT EXISTS secrets (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type       secret_type NOT NULL,
    name       TEXT        NOT NULL DEFAULT '',
    -- data stores the opaque client-encrypted blob.
    data       BYTEA       NOT NULL,
    -- meta is arbitrary plaintext metadata chosen by the user.
    meta       TEXT        NOT NULL DEFAULT '',
    -- version is incremented on every UPDATE to enable sync conflict detection.
    version    BIGINT      NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_secrets_user_id   ON secrets (user_id);
CREATE INDEX IF NOT EXISTS idx_secrets_version   ON secrets (user_id, version);
CREATE INDEX IF NOT EXISTS idx_secrets_type      ON secrets (user_id, type);

-- +goose Down
DROP INDEX IF EXISTS idx_secrets_type;
DROP INDEX IF EXISTS idx_secrets_version;
DROP INDEX IF EXISTS idx_secrets_user_id;
DROP TABLE IF EXISTS secrets;
DROP TYPE  IF EXISTS secret_type;