package service_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Bekw/gophkeeper/internal/server/model"
	"github.com/Bekw/gophkeeper/internal/server/service"
)

// ── fake repository ───────────────────────────────────────────────────────────

// fakeRepo is an in-memory implementation of model.Repository for testing.
type fakeRepo struct {
	users   map[string]*model.User   // login → user
	secrets map[string]*model.Secret // id → secret
	nextID  int
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		users:   make(map[string]*model.User),
		secrets: make(map[string]*model.Secret),
	}
}

func (r *fakeRepo) id() string {
	r.nextID++
	return fmt.Sprintf("id-%d", r.nextID)
}

func (r *fakeRepo) CreateUser(_ context.Context, login, hash string) (string, error) {
	if _, ok := r.users[login]; ok {
		return "", model.ErrLoginTaken
	}
	u := &model.User{ID: r.id(), Login: login, PasswordHash: hash}
	r.users[login] = u
	return u.ID, nil
}

func (r *fakeRepo) GetUserByLogin(_ context.Context, login string) (*model.User, error) {
	u, ok := r.users[login]
	if !ok {
		return nil, model.ErrNotFound
	}
	return u, nil
}

func (r *fakeRepo) CreateSecret(_ context.Context, s *model.Secret) (string, error) {
	id := r.id()
	cp := *s
	cp.ID = id
	cp.Version = 1
	cp.UpdatedAt = time.Now()
	r.secrets[id] = &cp
	return id, nil
}

func (r *fakeRepo) GetSecret(_ context.Context, id string) (*model.Secret, error) {
	s, ok := r.secrets[id]
	if !ok {
		return nil, model.ErrNotFound
	}
	cp := *s
	return &cp, nil
}

func (r *fakeRepo) ListSecrets(_ context.Context, userID string, tf model.SecretType) ([]*model.Secret, error) {
	var out []*model.Secret
	for _, s := range r.secrets {
		if s.UserID != userID {
			continue
		}
		if tf != "" && s.Type != tf {
			continue
		}
		cp := *s
		out = append(out, &cp)
	}
	return out, nil
}

func (r *fakeRepo) UpdateSecret(_ context.Context, s *model.Secret) error {
	existing, ok := r.secrets[s.ID]
	if !ok {
		return model.ErrNotFound
	}
	existing.Name = s.Name
	existing.Data = s.Data
	existing.Meta = s.Meta
	existing.Version++
	existing.UpdatedAt = time.Now()
	return nil
}

func (r *fakeRepo) DeleteSecret(_ context.Context, id string) error {
	if _, ok := r.secrets[id]; !ok {
		return model.ErrNotFound
	}
	delete(r.secrets, id)
	return nil
}

func (r *fakeRepo) SyncSecrets(_ context.Context, userID string, since int64) ([]*model.Secret, error) {
	var out []*model.Secret
	for _, s := range r.secrets {
		if s.UserID == userID && s.Version > since {
			cp := *s
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (r *fakeRepo) Ping(_ context.Context) error { return nil }
func (r *fakeRepo) Close()                       {}

// ── auth service tests ────────────────────────────────────────────────────────

func newAuthSvc(t *testing.T) (*service.AuthService, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	svc := service.NewAuthService(repo, "test-secret", time.Hour)
	return svc, repo
}

func TestRegisterSuccess(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	token, err := svc.Register(context.Background(), "alice", "password123")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token")
	}
}

func TestRegisterDuplicateLogin(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	_, _ = svc.Register(context.Background(), "alice", "password123")
	_, err := svc.Register(context.Background(), "alice", "other")
	if !errors.Is(err, model.ErrLoginTaken) {
		t.Errorf("want ErrLoginTaken, got %v", err)
	}
}

func TestRegisterShortPassword(t *testing.T) {
	t.Parallel()
	// The service itself doesn't validate length — the gRPC handler does.
	// But we still register to ensure bcrypt doesn't fail on short input.
	svc, _ := newAuthSvc(t)
	_, err := svc.Register(context.Background(), "bob", "x")
	if err != nil {
		t.Fatalf("Register with short password should not fail at service layer: %v", err)
	}
}

func TestLoginSuccess(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	_, _ = svc.Register(context.Background(), "alice", "password123")
	token, err := svc.Login(context.Background(), "alice", "password123")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if token == "" {
		t.Error("expected non-empty token")
	}
}

func TestLoginWrongPassword(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	_, _ = svc.Register(context.Background(), "alice", "password123")
	_, err := svc.Login(context.Background(), "alice", "wrongpassword")
	if !errors.Is(err, model.ErrInvalidCredentials) {
		t.Errorf("want ErrInvalidCredentials, got %v", err)
	}
}

func TestLoginUnknownUser(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	_, err := svc.Login(context.Background(), "ghost", "pass")
	if !errors.Is(err, model.ErrInvalidCredentials) {
		t.Errorf("want ErrInvalidCredentials, got %v", err)
	}
}

func TestValidateToken(t *testing.T) {
	t.Parallel()
	svc, repo := newAuthSvc(t)

	token, _ := svc.Register(context.Background(), "alice", "pass")
	userID, err := svc.ValidateToken(token)
	if err != nil {
		t.Fatalf("ValidateToken: %v", err)
	}

	u, _ := repo.GetUserByLogin(context.Background(), "alice")
	if userID != u.ID {
		t.Errorf("token userID = %q, want %q", userID, u.ID)
	}
}

func TestValidateTokenInvalid(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvc(t)

	_, err := svc.ValidateToken("not.a.jwt")
	if err == nil {
		t.Fatal("expected error for invalid token, got nil")
	}
}

func TestValidateTokenWrongSecret(t *testing.T) {
	t.Parallel()
	svc1 := service.NewAuthService(newFakeRepo(), "secret-A", time.Hour)
	svc2 := service.NewAuthService(newFakeRepo(), "secret-B", time.Hour)

	_, _ = svc1.(*service.AuthService) // type assertion for repo access via fake
	_ = svc2

	repo := newFakeRepo()
	s1 := service.NewAuthService(repo, "secret-A", time.Hour)
	s2 := service.NewAuthService(repo, "secret-B", time.Hour)

	token, _ := s1.Register(context.Background(), "alice", "pass")
	_, err := s2.ValidateToken(token)
	if err == nil {
		t.Fatal("expected error when validating token with wrong secret")
	}
}
