package authgraph

import "time"

// Config holds configuration for the Authgraph client.
type Config struct {
	// BaseURL of the Authgraph API (e.g., "https://api.authgraph.dev").
	BaseURL string

	// APIKey for authentication.
	APIKey string

	// Timeout for HTTP requests (default: 5s).
	Timeout time.Duration

	// CacheEnabled enables the local decision cache (default: true).
	CacheEnabled *bool

	// CacheTTL is how long cached decisions are valid (default: 10s).
	CacheTTL time.Duration

	// CacheMax is the maximum cache entries (default: 10000).
	CacheMax int
}

// Subject in a permission check or tuple.
type Subject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Resource in a permission check or tuple.
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// EvalContext provides conditional evaluation context.
type EvalContext struct {
	IP       string            `json:"ip,omitempty"`
	MFA      *bool             `json:"mfa,omitempty"`
	TaskID   string            `json:"task_id,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// CheckRequest is the input for a permission check.
type CheckRequest struct {
	Subject    Subject      `json:"-"`
	Permission string       `json:"-"`
	Resource   Resource     `json:"-"`
	Trace      bool         `json:"trace,omitempty"`
	Context    *EvalContext `json:"context,omitempty"`
}

// CheckResponse is the result of a permission check.
type CheckResponse struct {
	Allowed  bool     `json:"allowed"`
	Path     []string `json:"path,omitempty"`
	Cached   bool     `json:"cached"`
	Duration string   `json:"duration"`
}

// GrantCondition is an optional condition on a tuple.
type GrantCondition struct {
	ValidFrom string                   `json:"valid_from,omitempty"`
	ExpiresAt string                   `json:"expires_at,omitempty"`
	Context   []map[string]interface{} `json:"context,omitempty"`
}

// GrantRequest is the input for creating a tuple.
type GrantRequest struct {
	Subject   Subject         `json:"-"`
	Relation  string          `json:"-"`
	Resource  Resource        `json:"-"`
	Condition *GrantCondition `json:"condition,omitempty"`
}

// GrantResponse is the result of creating a tuple.
type GrantResponse struct {
	ID           string `json:"id"`
	SubjectType  string `json:"subject_type"`
	SubjectID    string `json:"subject_id"`
	Relation     string `json:"relation"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	CreatedAt    string `json:"created_at"`
}

// RevokeRequest is the input for deleting a tuple.
type RevokeRequest struct {
	Subject  Subject  `json:"-"`
	Relation string   `json:"-"`
	Resource Resource `json:"-"`
}

// ListResourcesRequest is the input for listing accessible resources.
type ListResourcesRequest struct {
	Subject      Subject `json:"-"`
	Permission   string  `json:"-"`
	ResourceType string  `json:"-"`
	Limit        int     `json:"limit,omitempty"`
	Offset       int     `json:"offset,omitempty"`
}

// ResourceEntry is a single resource in list results.
type ResourceEntry struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Relation     string `json:"relation"`
}

// PageInfo holds pagination metadata.
type PageInfo struct {
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

// ListResourcesResponse is the result of listing resources.
type ListResourcesResponse struct {
	Resources []ResourceEntry `json:"resources"`
	Page      PageInfo        `json:"page"`
}

// ListSubjectsRequest is the input for listing subjects.
type ListSubjectsRequest struct {
	Resource    Resource `json:"-"`
	Permission  string   `json:"-"`
	SubjectType string   `json:"subject_type,omitempty"`
	Limit       int      `json:"limit,omitempty"`
	Offset      int      `json:"offset,omitempty"`
}

// SubjectEntry is a single subject in list results.
type SubjectEntry struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	Relation    string `json:"relation"`
}

// ListSubjectsResponse is the result of listing subjects.
type ListSubjectsResponse struct {
	Subjects []SubjectEntry `json:"subjects"`
	Page     PageInfo       `json:"page"`
}

// WhatCanRequest is the input for getting all permissions.
type WhatCanRequest struct {
	Subject  Subject  `json:"-"`
	Resource Resource `json:"-"`
}

// WhatCanResponse is the result of a what-can query.
type WhatCanResponse struct {
	Permissions []string `json:"permissions"`
}
