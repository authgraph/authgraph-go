// Package grpc provides Authgraph interceptors for gRPC servers.
package grpc

import (
	"context"

	authgraph "github.com/authgraph/authgraph-go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SubjectFromContext extracts the subject from the gRPC context.
type SubjectFromContext func(ctx context.Context) authgraph.Subject

// ResourceFromRequest extracts the resource from the gRPC request.
type ResourceFromRequest func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo) authgraph.Resource

// PermissionFromMethod maps a gRPC method to a permission string.
type PermissionFromMethod func(method string) string

// InterceptorConfig configures the gRPC unary interceptor.
type InterceptorConfig struct {
	// Client is the Authgraph client.
	Client *authgraph.Client

	// SubjectFrom extracts the subject from the context (e.g., from metadata/JWT).
	SubjectFrom SubjectFromContext

	// ResourceFrom extracts the resource from the request.
	ResourceFrom ResourceFromRequest

	// PermissionFrom maps a gRPC full method name to a permission.
	PermissionFrom PermissionFromMethod

	// SkipMethods is a set of methods that don't require authorization.
	SkipMethods map[string]bool
}

// UnaryServerInterceptor returns a gRPC unary interceptor that checks permissions.
//
// Example:
//
//	client, _ := authgraph.NewClient(authgraph.Config{...})
//
//	interceptor := aggrpc.UnaryServerInterceptor(aggrpc.InterceptorConfig{
//		Client: client,
//		SubjectFrom: func(ctx context.Context) authgraph.Subject {
//			userID := getUserIDFromMetadata(ctx)
//			return authgraph.Subject{Type: "user", ID: userID}
//		},
//		ResourceFrom: func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo) authgraph.Resource {
//			// Extract from request message
//			return authgraph.Resource{Type: "document", ID: getDocID(req)}
//		},
//		PermissionFrom: func(method string) string {
//			// Map gRPC method to permission
//			switch method {
//			case "/docs.v1.DocumentService/GetDocument":
//				return "read"
//			case "/docs.v1.DocumentService/UpdateDocument":
//				return "write"
//			default:
//				return "access"
//			}
//		},
//		SkipMethods: map[string]bool{
//			"/grpc.health.v1.Health/Check": true,
//		},
//	})
//
//	server := grpc.NewServer(grpc.UnaryInterceptor(interceptor))
func UnaryServerInterceptor(cfg InterceptorConfig) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		// Skip methods that don't need auth
		if cfg.SkipMethods[info.FullMethod] {
			return handler(ctx, req)
		}

		subject := cfg.SubjectFrom(ctx)
		resource := cfg.ResourceFrom(ctx, req, info)
		permission := cfg.PermissionFrom(info.FullMethod)

		result, err := cfg.Client.Check(ctx, authgraph.CheckRequest{
			Subject:    subject,
			Permission: permission,
			Resource:   resource,
		})
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "permission check failed: %v", err)
		}

		if !result.Allowed {
			return nil, status.Error(codes.PermissionDenied, "you do not have permission to perform this action")
		}

		return handler(ctx, req)
	}
}
