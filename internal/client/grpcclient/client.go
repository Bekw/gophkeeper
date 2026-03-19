package grpcclient

import (
	"context"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/Bekw/gophkeeper/internal/server/grpcapi/pb"
)

type Client struct {
	conn  *grpc.ClientConn
	stub  pb.GophKeeperServiceClient
	token string
}

func New(addr, certFile string) (*Client, error) {
	var dialOpt grpc.DialOption

	if certFile != "" {
		creds, err := credentials.NewClientTLSFromFile(certFile, "")
		if err != nil {
			return nil, fmt.Errorf("grpcclient: load TLS cert: %w", err)
		}
		dialOpt = grpc.WithTransportCredentials(creds)
	} else {
		dialOpt = grpc.WithTransportCredentials(insecure.NewCredentials())
	}

	conn, err := grpc.NewClient(addr, dialOpt)
	if err != nil {
		return nil, fmt.Errorf("grpcclient: dial %s: %w", addr, err)
	}

	return &Client{conn: conn, stub: pb.NewGophKeeperServiceClient(conn)}, nil
}

// Close releases the underlying connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// SetToken stores the JWT so it is sent with every subsequent request.
func (c *Client) SetToken(token string) {
	c.token = token
}

// Token returns the currently stored JWT.
func (c *Client) Token() string {
	return c.token
}

// ctxWithAuth injects the token into the outgoing gRPC metadata context.
func (c *Client) ctxWithAuth(ctx context.Context) context.Context {
	if c.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token)
}

// Register calls the Register RPC and returns the JWT token.
func (c *Client) Register(ctx context.Context, login, password string) (string, error) {
	resp, err := c.stub.Register(ctx, &pb.RegisterRequest{
		Login:    login,
		Password: password,
	})
	if err != nil {
		return "", err
	}
	return resp.GetToken(), nil
}

// Login calls the Login RPC and returns the JWT token.
func (c *Client) Login(ctx context.Context, login, password string) (string, error) {
	resp, err := c.stub.Login(ctx, &pb.LoginRequest{
		Login:    login,
		Password: password,
	})
	if err != nil {
		return "", err
	}
	return resp.GetToken(), nil
}

// CreateSecret calls the CreateSecret RPC and returns the new secret's UUID.
func (c *Client) CreateSecret(ctx context.Context, req *pb.CreateSecretRequest) (string, error) {
	resp, err := c.stub.CreateSecret(c.ctxWithAuth(ctx), req)
	if err != nil {
		return "", err
	}
	return resp.GetId(), nil
}

// GetSecret calls the GetSecret RPC.
func (c *Client) GetSecret(ctx context.Context, id string) (*pb.Secret, error) {
	resp, err := c.stub.GetSecret(c.ctxWithAuth(ctx), &pb.GetSecretRequest{Id: id})
	if err != nil {
		return nil, err
	}
	return resp.GetSecret(), nil
}

// ListSecrets calls the ListSecrets RPC with an optional type filter.
func (c *Client) ListSecrets(ctx context.Context, typeFilter pb.SecretType) ([]*pb.Secret, error) {
	resp, err := c.stub.ListSecrets(c.ctxWithAuth(ctx), &pb.ListSecretsRequest{
		TypeFilter: typeFilter,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetSecrets(), nil
}

// UpdateSecret calls the UpdateSecret RPC.
func (c *Client) UpdateSecret(ctx context.Context, req *pb.UpdateSecretRequest) error {
	_, err := c.stub.UpdateSecret(c.ctxWithAuth(ctx), req)
	return err
}

// DeleteSecret calls the DeleteSecret RPC.
func (c *Client) DeleteSecret(ctx context.Context, id string) error {
	_, err := c.stub.DeleteSecret(c.ctxWithAuth(ctx), &pb.DeleteSecretRequest{Id: id})
	return err
}

// Sync calls the Sync RPC and returns new/updated secrets since sinceVersion.
func (c *Client) Sync(ctx context.Context, sinceVersion int64) ([]*pb.Secret, int64, error) {
	resp, err := c.stub.Sync(c.ctxWithAuth(ctx), &pb.SyncRequest{SinceVersion: sinceVersion})
	if err != nil {
		return nil, 0, err
	}
	return resp.GetSecrets(), resp.GetMaxVersion(), nil
}
