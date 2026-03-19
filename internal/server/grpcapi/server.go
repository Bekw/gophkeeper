// Package grpcapi implements the GophKeeperService gRPC server.
package grpcapi

import (
	"context"
	"errors"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Bekw/gophkeeper/internal/server/grpcapi/pb"
	"github.com/Bekw/gophkeeper/internal/server/model"
	"github.com/Bekw/gophkeeper/internal/server/service"
)

const (
	// authMetaKey is the gRPC metadata key carrying the JWT Bearer token.
	authMetaKey = "authorization"
	// bearerPrefix is the optional "Bearer " prefix clients may include.
	bearerPrefix = "bearer "
)

// Server implements pb.GophKeeperServiceServer.
type Server struct {
	pb.UnimplementedGophKeeperServiceServer

	auth    *service.AuthService
	secrets *service.SecretService
	log     *zap.Logger
}

// New creates a Server with the provided service instances and logger.
func New(auth *service.AuthService, secrets *service.SecretService, log *zap.Logger) *Server {
	if log == nil {
		log = zap.NewNop()
	}
	return &Server{auth: auth, secrets: secrets, log: log}
}

// Register attaches the server to a gRPC server instance.
func (s *Server) Register(gs *grpc.Server) {
	pb.RegisterGophKeeperServiceServer(gs, s)
}

// ─── Auth RPCs ───────────────────────────────────────────────────────────────

// Register implements pb.GophKeeperServiceServer.
func (s *Server) Register(ctx context.Context, req *pb.RegisterRequest) (*pb.RegisterResponse, error) {
	login := strings.TrimSpace(req.GetLogin())
	password := strings.TrimSpace(req.GetPassword())

	if login == "" || password == "" {
		return nil, status.Error(codes.InvalidArgument, "login and password are required")
	}
	if len(password) < 6 {
		return nil, status.Error(codes.InvalidArgument, "password must be at least 6 characters")
	}

	token, err := s.auth.Register(ctx, login, password)
	if err != nil {
		if errors.Is(err, model.ErrLoginTaken) {
			return nil, status.Error(codes.AlreadyExists, "login already taken")
		}
		s.log.Error("register error", zap.Error(err))
		return nil, status.Error(codes.Internal, "internal error")
	}

	return &pb.RegisterResponse{Token: token}, nil
}

// Login implements pb.GophKeeperServiceServer.
func (s *Server) Login(ctx context.Context, req *pb.LoginRequest) (*pb.LoginResponse, error) {
	login := strings.TrimSpace(req.GetLogin())
	password := strings.TrimSpace(req.GetPassword())

	if login == "" || password == "" {
		return nil, status.Error(codes.InvalidArgument, "login and password are required")
	}

	token, err := s.auth.Login(ctx, login, password)
	if err != nil {
		if errors.Is(err, model.ErrInvalidCredentials) {
			return nil, status.Error(codes.Unauthenticated, "invalid credentials")
		}
		s.log.Error("login error", zap.Error(err))
		return nil, status.Error(codes.Internal, "internal error")
	}

	return &pb.LoginResponse{Token: token}, nil
}

// ─── Secret RPCs ─────────────────────────────────────────────────────────────

// CreateSecret implements pb.GophKeeperServiceServer.
func (s *Server) CreateSecret(ctx context.Context, req *pb.CreateSecretRequest) (*pb.CreateSecretResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	if len(req.GetData()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "data must not be empty")
	}

	secret := &model.Secret{
		UserID: userID,
		Type:   protoTypeToModel(req.GetType()),
		Name:   req.GetName(),
		Data:   req.GetData(),
		Meta:   req.GetMeta(),
	}

	id, err := s.secrets.Create(ctx, secret)
	if err != nil {
		s.log.Error("create secret", zap.Error(err))
		return nil, status.Error(codes.Internal, "internal error")
	}

	return &pb.CreateSecretResponse{Id: id}, nil
}

// GetSecret implements pb.GophKeeperServiceServer.
func (s *Server) GetSecret(ctx context.Context, req *pb.GetSecretRequest) (*pb.GetSecretResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.GetId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}

	sec, err := s.secrets.Get(ctx, req.GetId(), userID)
	if err != nil {
		return nil, mapError(err)
	}

	return &pb.GetSecretResponse{Secret: modelToProto(sec)}, nil
}

// ListSecrets implements pb.GophKeeperServiceServer.
func (s *Server) ListSecrets(ctx context.Context, req *pb.ListSecretsRequest) (*pb.ListSecretsResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	typeFilter := protoTypeToModel(req.GetTypeFilter())
	secrets, err := s.secrets.List(ctx, userID, typeFilter)
	if err != nil {
		s.log.Error("list secrets", zap.Error(err))
		return nil, status.Error(codes.Internal, "internal error")
	}

	out := make([]*pb.Secret, 0, len(secrets))
	for _, sec := range secrets {
		p := modelToProto(sec)
		p.Data = nil // omit encrypted blobs from list responses
		out = append(out, p)
	}

	return &pb.ListSecretsResponse{Secrets: out}, nil
}

// UpdateSecret implements pb.GophKeeperServiceServer.
func (s *Server) UpdateSecret(ctx context.Context, req *pb.UpdateSecretRequest) (*pb.UpdateSecretResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.GetId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}
	if len(req.GetData()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "data must not be empty")
	}

	sec := &model.Secret{
		ID:     req.GetId(),
		UserID: userID,
		Name:   req.GetName(),
		Data:   req.GetData(),
		Meta:   req.GetMeta(),
	}

	if err := s.secrets.Update(ctx, sec); err != nil {
		return nil, mapError(err)
	}

	return &pb.UpdateSecretResponse{}, nil
}

// DeleteSecret implements pb.GophKeeperServiceServer.
func (s *Server) DeleteSecret(ctx context.Context, req *pb.DeleteSecretRequest) (*pb.DeleteSecretResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.GetId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "id is required")
	}

	if err := s.secrets.Delete(ctx, req.GetId(), userID); err != nil {
		return nil, mapError(err)
	}

	return &pb.DeleteSecretResponse{}, nil
}

// Sync implements pb.GophKeeperServiceServer.
func (s *Server) Sync(ctx context.Context, req *pb.SyncRequest) (*pb.SyncResponse, error) {
	userID, err := s.userIDFromCtx(ctx)
	if err != nil {
		return nil, err
	}

	secrets, maxVersion, err := s.secrets.Sync(ctx, userID, req.GetSinceVersion())
	if err != nil {
		s.log.Error("sync", zap.Error(err))
		return nil, status.Error(codes.Internal, "internal error")
	}

	out := make([]*pb.Secret, 0, len(secrets))
	for _, sec := range secrets {
		out = append(out, modelToProto(sec))
	}

	return &pb.SyncResponse{Secrets: out, MaxVersion: maxVersion}, nil
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// userIDFromCtx extracts and validates the JWT from incoming gRPC metadata.
func (s *Server) userIDFromCtx(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "missing metadata")
	}

	vals := md.Get(authMetaKey)
	if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		return "", status.Error(codes.Unauthenticated, "missing authorization token")
	}

	raw := strings.TrimSpace(vals[0])
	if strings.HasPrefix(strings.ToLower(raw), bearerPrefix) {
		raw = strings.TrimSpace(raw[len(bearerPrefix):])
	}

	userID, err := s.auth.ValidateToken(raw)
	if err != nil {
		return "", status.Error(codes.Unauthenticated, "invalid or expired token")
	}
	return userID, nil
}

// mapError converts domain errors to appropriate gRPC status codes.
func mapError(err error) error {
	switch {
	case errors.Is(err, model.ErrNotFound):
		return status.Error(codes.NotFound, "not found")
	case errors.Is(err, model.ErrForbidden):
		return status.Error(codes.PermissionDenied, "access forbidden")
	case errors.Is(err, model.ErrLoginTaken):
		return status.Error(codes.AlreadyExists, "login already taken")
	case errors.Is(err, model.ErrInvalidCredentials):
		return status.Error(codes.Unauthenticated, "invalid credentials")
	default:
		return status.Error(codes.Internal, "internal error")
	}
}

// protoTypeToModel converts a proto SecretType enum to the model equivalent.
func protoTypeToModel(t pb.SecretType) model.SecretType {
	switch t {
	case pb.SecretType_SECRET_TYPE_LOGIN_PASSWORD:
		return model.SecretTypeLoginPassword
	case pb.SecretType_SECRET_TYPE_TEXT:
		return model.SecretTypeText
	case pb.SecretType_SECRET_TYPE_BINARY:
		return model.SecretTypeBinary
	case pb.SecretType_SECRET_TYPE_CARD:
		return model.SecretTypeCard
	default:
		return ""
	}
}

// modelTypeToProto converts a model SecretType to the proto enum.
func modelTypeToProto(t model.SecretType) pb.SecretType {
	switch t {
	case model.SecretTypeLoginPassword:
		return pb.SecretType_SECRET_TYPE_LOGIN_PASSWORD
	case model.SecretTypeText:
		return pb.SecretType_SECRET_TYPE_TEXT
	case model.SecretTypeBinary:
		return pb.SecretType_SECRET_TYPE_BINARY
	case model.SecretTypeCard:
		return pb.SecretType_SECRET_TYPE_CARD
	default:
		return pb.SecretType_SECRET_TYPE_UNSPECIFIED
	}
}

// modelToProto converts a model.Secret to its proto representation.
func modelToProto(s *model.Secret) *pb.Secret {
	return &pb.Secret{
		Id:        s.ID,
		Type:      modelTypeToProto(s.Type),
		Name:      s.Name,
		Data:      s.Data,
		Meta:      s.Meta,
		Version:   s.Version,
		UpdatedAt: timestamppb.New(s.UpdatedAt),
	}
}

// UnaryAuthInterceptor is a gRPC server interceptor that logs each RPC call.
// Authentication itself is handled inside each handler via userIDFromCtx.
func UnaryLogInterceptor(log *zap.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		log.Info("rpc",
			zap.String("method", info.FullMethod),
			zap.Duration("duration", time.Since(start)),
			zap.Error(err),
		)
		return resp, err
	}
}
