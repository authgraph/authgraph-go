// Package gin provides Authgraph middleware for the Gin web framework.
package gin

import (
	"net/http"

	authgraph "github.com/authgraph/authgraph-go"
	"github.com/gin-gonic/gin"
)

// SubjectFunc extracts the subject from the Gin context.
type SubjectFunc func(c *gin.Context) authgraph.Subject

// ResourceFunc extracts the resource from the Gin context.
type ResourceFunc func(c *gin.Context) authgraph.Resource

// Options configures the Authgraph Gin middleware.
type Options struct {
	// SubjectFrom extracts the subject from the request context.
	SubjectFrom SubjectFunc

	// Action is the permission to check.
	Action string

	// ResourceFrom extracts the resource from the request context.
	ResourceFrom ResourceFunc

	// OnDenied is an optional custom handler for denied requests.
	// If nil, returns 403 with a JSON error body.
	OnDenied gin.HandlerFunc
}

// RequirePermission returns a Gin middleware that checks permissions via Authgraph.
//
// Example:
//
//	client, _ := authgraph.NewClient(authgraph.Config{...})
//
//	r.PUT("/documents/:id", aggin.RequirePermission(client, aggin.Options{
//		SubjectFrom: func(c *gin.Context) authgraph.Subject {
//			return authgraph.Subject{Type: "user", ID: c.GetString("user_id")}
//		},
//		Action: "edit",
//		ResourceFrom: func(c *gin.Context) authgraph.Resource {
//			return authgraph.Resource{Type: "document", ID: c.Param("id")}
//		},
//	}), editDocumentHandler)
func RequirePermission(client *authgraph.Client, opts Options) gin.HandlerFunc {
	return func(c *gin.Context) {
		subject := opts.SubjectFrom(c)
		resource := opts.ResourceFrom(c)

		result, err := client.Check(c.Request.Context(), authgraph.CheckRequest{
			Subject:    subject,
			Permission: opts.Action,
			Resource:   resource,
		})
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error":   "permission_check_failed",
				"message": "Unable to verify permissions",
			})
			return
		}

		if !result.Allowed {
			if opts.OnDenied != nil {
				opts.OnDenied(c)
				c.Abort()
				return
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "forbidden",
				"message": "You do not have permission to perform this action",
			})
			return
		}

		// Store result in context for downstream handlers
		c.Set("authgraph_result", result)
		c.Next()
	}
}
