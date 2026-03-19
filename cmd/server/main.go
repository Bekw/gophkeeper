// Command server starts the GophKeeper gRPC server.
//
// Configuration is read from environment variables and command-line flags.
// See internal/server/config for details.
//
// Usage:
//
//	server -a localhost:3200 -d "postgres://..." -s "jwt-secret"
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pressly/goose/v3"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/Bekw/gophkeeper/internal/server/config"
	"github.com/Bekw/gophkeeper/internal/server/grpcapi"
	"github.com/Bekw/gophkeeper/internal/server/repository"
	"github.com/Bekw/gophkeeper/internal/server/service"
	"github.com/Bekw/gophkeeper/pkg/logger"
)

// migrationsFS embeds SQL migration files into the binary so that the server
// can apply them without requiring the files on disk at runtime.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

// Build metadata injected at compile time via -ldflags.
var (
	buildVersion = "N/A"
	buildDate    = "N/A"
)

func main() {
	fmt.Printf("GophKeeper server  version=%s  built=%s\n", buildVersion, buildDate)

	cfg := config.Load()
	log := logger.Must(cfg.Debug)
	defer func() { _ = log.Sync() }()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// ── Database ──────────────────────────────────────────────────────────────
	repo, err := repository.New(ctx, cfg.DatabaseDSN)
	if err != nil {
		log.Fatal("connect to database", zap.Error(err))
	}
	defer repo.Close()

	if err := runMigrations(cfg.DatabaseDSN, log); err != nil {
		log.Fatal("migrations failed", zap.Error(err))
	}

	// ── Services ──────────────────────────────────────────────────────────────
	tokenTTL := time.Duration(cfg.TokenTTLHours) * time.Hour
	authSvc := service.NewAuthService(repo, cfg.JWTSecret, tokenTTL)
	secretSvc := service.NewSecretService(repo)

	// ── gRPC server ───────────────────────────────────────────────────────────
	var serverOpts []grpc.ServerOption
	serverOpts = append(serverOpts, grpc.ChainUnaryInterceptor(
		grpcapi.UnaryLogInterceptor(log),
	))

	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		creds, err := credentials.NewServerTLSFromFile(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Fatal("load TLS credentials", zap.Error(err))
		}
		serverOpts = append(serverOpts, grpc.Creds(creds))
		log.Info("TLS enabled")
	} else {
		log.Warn("TLS disabled — running in insecure mode (not suitable for production)")
	}

	grpcServer := grpc.NewServer(serverOpts...)
	apiServer := grpcapi.New(authSvc, secretSvc, log)
	apiServer.Register(grpcServer)

	lis, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		log.Fatal("listen", zap.Error(err))
	}

	// ── Run until signal ──────────────────────────────────────────────────────
	log.Info("server started", zap.String("address", cfg.Address))

	go func() {
		if err := grpcServer.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			log.Error("serve error", zap.Error(err))
		}
	}()

	<-ctx.Done()
	log.Info("shutdown signal received, stopping…")

	stopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(stopped)
	}()

	select {
	case <-stopped:
		log.Info("server stopped gracefully")
	case <-time.After(10 * time.Second):
		grpcServer.Stop()
		log.Warn("server force-stopped after timeout")
	}
}

// runMigrations applies all pending SQL migrations using goose.
func runMigrations(dsn string, log *zap.Logger) error {
	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("goose: set dialect: %w", err)
	}

	db, err := goose.OpenDBWithDriver("postgres", dsn)
	if err != nil {
		return fmt.Errorf("goose: open db: %w", err)
	}
	defer func() { _ = db.Close() }()

	if err := goose.Up(db, "migrations"); err != nil {
		return fmt.Errorf("goose: up: %w", err)
	}

	log.Info("migrations applied successfully")
	return nil
}
