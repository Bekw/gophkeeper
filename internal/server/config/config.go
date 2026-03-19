// Package config provides runtime configuration for the GophKeeper server.
// Values are resolved from environment variables and command-line flags,
// with environment variables taking precedence.
package config

import (
	"flag"
	"os"
)

const (
	// DefaultAddress is the default gRPC listen address.
	DefaultAddress = "localhost:3200"
	// DefaultDSN is the default PostgreSQL connection string.
	DefaultDSN = "postgres://postgres:postgres@localhost:5432/gophkeeper?sslmode=disable"
	// DefaultJWTSecret is used when no secret is provided — MUST be overridden in production.
	DefaultJWTSecret = "change-me-in-production"
	// DefaultTokenTTL is the JWT lifetime in hours.
	DefaultTokenTTL = 72
)

// Config holds all tunable parameters for the GophKeeper server.
type Config struct {
	// Address is the gRPC server listen address (host:port).
	Address string
	// DatabaseDSN is the PostgreSQL connection string.
	DatabaseDSN string
	// JWTSecret is the HMAC secret used to sign and verify JWT tokens.
	JWTSecret string
	// TLSCertFile is the path to the TLS certificate (PEM). Empty = insecure mode.
	TLSCertFile string
	// TLSKeyFile is the path to the TLS private key (PEM). Empty = insecure mode.
	TLSKeyFile string
	// Debug enables verbose development logging when true.
	Debug bool
	// TokenTTLHours controls how long a JWT remains valid.
	TokenTTLHours int
}

// Load builds a Config by merging command-line flags and environment variables.
// Environment variables override flag defaults but are themselves overridden by
// explicit flag values provided on the command line.
func Load() Config {
	cfg := Config{}

	flag.StringVar(&cfg.Address, "a", DefaultAddress, "gRPC listen address")
	flag.StringVar(&cfg.DatabaseDSN, "d", DefaultDSN, "PostgreSQL DSN")
	flag.StringVar(&cfg.JWTSecret, "s", DefaultJWTSecret, "JWT HMAC secret")
	flag.StringVar(&cfg.TLSCertFile, "cert", "", "TLS certificate file (PEM)")
	flag.StringVar(&cfg.TLSKeyFile, "key", "", "TLS key file (PEM)")
	flag.BoolVar(&cfg.Debug, "debug", false, "Enable debug logging")
	flag.IntVar(&cfg.TokenTTLHours, "ttl", DefaultTokenTTL, "JWT TTL in hours")
	flag.Parse()

	// Environment variables override flag defaults.
	if v := os.Getenv("GOPHKEEPER_ADDRESS"); v != "" {
		cfg.Address = v
	}
	if v := os.Getenv("GOPHKEEPER_DATABASE_DSN"); v != "" {
		cfg.DatabaseDSN = v
	}
	if v := os.Getenv("GOPHKEEPER_JWT_SECRET"); v != "" {
		cfg.JWTSecret = v
	}
	if v := os.Getenv("GOPHKEEPER_TLS_CERT"); v != "" {
		cfg.TLSCertFile = v
	}
	if v := os.Getenv("GOPHKEEPER_TLS_KEY"); v != "" {
		cfg.TLSKeyFile = v
	}

	return cfg
}
