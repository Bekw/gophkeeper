// Package service contains the business logic for the GophKeeper server.
package service

import (
	"context"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Bekw/gophkeeper/internal/server/model"
)

// bcryptCost is the work factor for bcrypt password hashing.
const bcryptCost = 12

// Claims extends jwt.RegisteredClaims with a GophKeeper-specific UserID field.
type Claims struct {
	jwt.RegisteredClaims
	// UserID is the UUID of the authenticated user.
	UserID string `json:"uid"`
}

// AuthService handles user registration, login, and JWT operations.
type AuthService struct {
	repo      model.Repository
	jwtSecret []byte
	tokenTTL  time.Duration
}

// NewAuthService creates an AuthService.
// jwtSecret must be a non-empty secret; tokenTTL controls token validity.
func NewAuthService(repo model.Repository, jwtSecret string, tokenTTL time.Duration) *AuthService {
	return &AuthService{
		repo:      repo,
		jwtSecret: []byte(jwtSecret),
		tokenTTL:  tokenTTL,
	}
}

// Register hashes the password, persists the user, and returns a signed JWT.
// Returns model.ErrLoginTaken if the login is already in use.
func (s *AuthService) Register(ctx context.Context, login, password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", fmt.Errorf("auth: hash password: %w", err)
	}

	userID, err := s.repo.CreateUser(ctx, login, string(hash))
	if err != nil {
		return "", err
	}

	return s.buildToken(userID)
}

// Login verifies credentials and returns a signed JWT on success.
// Returns model.ErrInvalidCredentials on bad login or password.
func (s *AuthService) Login(ctx context.Context, login, password string) (string, error) {
	user, err := s.repo.GetUserByLogin(ctx, login)
	if err != nil {
		if isNotFound(err) {
			return "", model.ErrInvalidCredentials
		}
		return "", fmt.Errorf("auth: get user: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return "", model.ErrInvalidCredentials
	}

	return s.buildToken(user.ID)
}

// ValidateToken parses and validates a JWT, returning the embedded user ID.
func (s *AuthService) ValidateToken(tokenStr string) (string, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("auth: unexpected signing method: %v", t.Header["alg"])
		}
		return s.jwtSecret, nil
	})
	if err != nil || !token.Valid {
		return "", fmt.Errorf("auth: invalid token: %w", err)
	}
	return claims.UserID, nil
}

// buildToken creates and signs a JWT for the given user UUID.
func (s *AuthService) buildToken(userID string) (string, error) {
	now := time.Now()
	claims := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.tokenTTL)),
		},
		UserID: userID,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(s.jwtSecret)
	if err != nil {
		return "", fmt.Errorf("auth: sign token: %w", err)
	}
	return signed, nil
}

// isNotFound reports whether err is (or wraps) model.ErrNotFound.
func isNotFound(err error) bool {
	return err != nil && err.Error() == model.ErrNotFound.Error()
}
