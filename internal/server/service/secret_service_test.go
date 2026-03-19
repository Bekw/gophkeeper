package service_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Bekw/gophkeeper/internal/server/model"
	"github.com/Bekw/gophkeeper/internal/server/service"
)

func newSecretSvc(t *testing.T) (*service.SecretService, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	return service.NewSecretService(repo), repo
}

func makeSecret(userID string) *model.Secret {
	return &model.Secret{
		UserID: userID,
		Type:   model.SecretTypeLoginPassword,
		Name:   "test",
		Data:   []byte("encrypted-blob"),
		Meta:   "example.com",
	}
}

func TestCreateSecret(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, err := svc.Create(context.Background(), makeSecret("user-1"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if id == "" {
		t.Error("expected non-empty ID")
	}
}

func TestCreateSecretEmptyData(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	s := makeSecret("user-1")
	s.Data = nil
	_, err := svc.Create(context.Background(), s)
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestCreateSecretEmptyUserID(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	s := makeSecret("")
	_, err := svc.Create(context.Background(), s)
	if err == nil {
		t.Fatal("expected error for empty userID")
	}
}

func TestGetSecret(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))
	s, err := svc.Get(context.Background(), id, "user-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if s.ID != id {
		t.Errorf("got ID %q, want %q", s.ID, id)
	}
}

func TestGetSecretForbidden(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))
	_, err := svc.Get(context.Background(), id, "user-2")
	if !errors.Is(err, model.ErrForbidden) {
		t.Errorf("want ErrForbidden, got %v", err)
	}
}

func TestGetSecretNotFound(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	_, err := svc.Get(context.Background(), "nonexistent", "user-1")
	if !errors.Is(err, model.ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestListSecrets(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	for i := 0; i < 3; i++ {
		s := makeSecret("user-1")
		s.Name = fmt.Sprintf("entry-%d", i)
		_, _ = svc.Create(context.Background(), s)
	}
	// Another user's secret — should not appear in user-1's list.
	_, _ = svc.Create(context.Background(), makeSecret("user-2"))

	secrets, err := svc.List(context.Background(), "user-1", "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(secrets) != 3 {
		t.Errorf("expected 3 secrets, got %d", len(secrets))
	}
}

func TestListSecretsTypeFilter(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	login := makeSecret("user-1")
	login.Type = model.SecretTypeLoginPassword
	_, _ = svc.Create(context.Background(), login)

	text := makeSecret("user-1")
	text.Type = model.SecretTypeText
	_, _ = svc.Create(context.Background(), text)

	secrets, err := svc.List(context.Background(), "user-1", model.SecretTypeText)
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 1 {
		t.Errorf("expected 1 text secret, got %d", len(secrets))
	}
}

func TestUpdateSecret(t *testing.T) {
	t.Parallel()
	svc, repo := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))

	updated := &model.Secret{
		ID:     id,
		UserID: "user-1",
		Name:   "updated",
		Data:   []byte("new-blob"),
		Meta:   "new meta",
	}
	if err := svc.Update(context.Background(), updated); err != nil {
		t.Fatalf("Update: %v", err)
	}

	s, _ := repo.GetSecret(context.Background(), id)
	if s.Name != "updated" {
		t.Errorf("name not updated, got %q", s.Name)
	}
	if s.Version != 2 {
		t.Errorf("expected version 2, got %d", s.Version)
	}
}

func TestUpdateSecretForbidden(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))

	err := svc.Update(context.Background(), &model.Secret{
		ID:     id,
		UserID: "user-2",
		Data:   []byte("blob"),
	})
	if !errors.Is(err, model.ErrForbidden) {
		t.Errorf("want ErrForbidden, got %v", err)
	}
}

func TestDeleteSecret(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))
	if err := svc.Delete(context.Background(), id, "user-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	_, err := svc.Get(context.Background(), id, "user-1")
	if !errors.Is(err, model.ErrNotFound) {
		t.Errorf("want ErrNotFound after delete, got %v", err)
	}
}

func TestDeleteSecretForbidden(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))
	err := svc.Delete(context.Background(), id, "user-2")
	if !errors.Is(err, model.ErrForbidden) {
		t.Errorf("want ErrForbidden, got %v", err)
	}
}

func TestSyncSecrets(t *testing.T) {
	t.Parallel()
	svc, _ := newSecretSvc(t)

	id, _ := svc.Create(context.Background(), makeSecret("user-1"))

	// After creation version = 1.
	secrets, maxV, err := svc.Sync(context.Background(), "user-1", 0)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(secrets) != 1 {
		t.Errorf("expected 1 secret, got %d", len(secrets))
	}
	if maxV != 1 {
		t.Errorf("expected maxVersion 1, got %d", maxV)
	}

	// Update bumps version to 2.
	_ = svc.Update(context.Background(), &model.Secret{
		ID: id, UserID: "user-1", Data: []byte("new"), Name: "x",
	})

	secrets, maxV, err = svc.Sync(context.Background(), "user-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 1 {
		t.Errorf("expected 1 updated secret, got %d", len(secrets))
	}
	if maxV != 2 {
		t.Errorf("expected maxVersion 2, got %d", maxV)
	}

	// sinceVersion at current max returns nothing.
	secrets, _, _ = svc.Sync(context.Background(), "user-1", 2)
	if len(secrets) != 0 {
		t.Errorf("expected 0 secrets when already synced, got %d", len(secrets))
	}
}
