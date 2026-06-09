package authgraph

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// SchemaValidationResult is the result of validating a schema.
type SchemaValidationResult struct {
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors,omitempty"`
}

// ValidateSchema validates a permission schema without applying it.
func (c *Client) ValidateSchema(ctx context.Context, schema string) (*SchemaValidationResult, error) {
	body := map[string]interface{}{
		"schema":  schema,
		"dry_run": true,
	}

	var resp SchemaValidationResult
	if err := c.doRequest(ctx, http.MethodPost, "/v1/schema/validate", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PushSchema applies a permission schema to the environment.
func (c *Client) PushSchema(ctx context.Context, schema string) error {
	body := map[string]interface{}{
		"schema": schema,
	}

	if err := c.doRequest(ctx, http.MethodPost, "/v1/schema", body, nil); err != nil {
		return err
	}

	// Invalidate cache on schema change
	if c.cache != nil {
		c.cache.clear()
	}
	return nil
}

// GetSchema retrieves the current permission schema.
func (c *Client) GetSchema(ctx context.Context) (string, error) {
	var resp struct {
		Schema string `json:"schema"`
	}
	if err := c.doRequest(ctx, http.MethodGet, "/v1/schema", nil, &resp); err != nil {
		return "", err
	}
	return resp.Schema, nil
}

// ParseSubject parses a "type:id" string into a Subject.
func ParseSubject(s string) (Subject, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Subject{}, fmt.Errorf("invalid subject format %q: expected type:id", s)
	}
	return Subject{Type: parts[0], ID: parts[1]}, nil
}

// ParseResource parses a "type:id" string into a Resource.
func ParseResource(s string) (Resource, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Resource{}, fmt.Errorf("invalid resource format %q: expected type:id", s)
	}
	return Resource{Type: parts[0], ID: parts[1]}, nil
}
