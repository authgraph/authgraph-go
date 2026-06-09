package authgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	defaultTimeout  = 5 * time.Second
	defaultCacheTTL = 10 * time.Second
	defaultCacheMax = 10_000
	userAgent       = "authgraph-go/0.1.0"
)

// Client is the Authgraph permission engine client.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
	cache   *decisionCache
}

// NewClient creates a new Authgraph client.
func NewClient(cfg Config) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("authgraph: BaseURL is required")
	}
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("authgraph: APIKey is required")
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}

	cacheEnabled := true
	if cfg.CacheEnabled != nil {
		cacheEnabled = *cfg.CacheEnabled
	}

	var cache *decisionCache
	if cacheEnabled {
		ttl := cfg.CacheTTL
		if ttl == 0 {
			ttl = defaultCacheTTL
		}
		max := cfg.CacheMax
		if max == 0 {
			max = defaultCacheMax
		}
		cache = newDecisionCache(max, ttl)
	}

	return &Client{
		baseURL: cfg.BaseURL,
		apiKey:  cfg.APIKey,
		http:    &http.Client{Timeout: timeout},
		cache:   cache,
	}, nil
}

// Check verifies if a subject has a permission on a resource.
func (c *Client) Check(ctx context.Context, req CheckRequest) (*CheckResponse, error) {
	key := cacheKey(req.Subject.Type, req.Subject.ID, req.Permission, req.Resource.Type, req.Resource.ID)

	if c.cache != nil {
		if allowed, ok := c.cache.get(key); ok {
			return &CheckResponse{Allowed: allowed, Cached: true, Duration: "0ms"}, nil
		}
	}

	body := map[string]interface{}{
		"subject_type":  req.Subject.Type,
		"subject_id":    req.Subject.ID,
		"permission":    req.Permission,
		"resource_type": req.Resource.Type,
		"resource_id":   req.Resource.ID,
	}
	if req.Trace {
		body["trace"] = true
	}
	if req.Context != nil {
		body["context"] = req.Context
	}

	var resp CheckResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/check", body, &resp); err != nil {
		return nil, err
	}

	if c.cache != nil {
		c.cache.set(key, resp.Allowed)
	}

	resp.Cached = false
	return &resp, nil
}

// BatchCheck checks multiple permissions in a single request.
func (c *Client) BatchCheck(ctx context.Context, checks []CheckRequest) ([]CheckResponse, error) {
	apiChecks := make([]map[string]interface{}, len(checks))
	for i, ch := range checks {
		m := map[string]interface{}{
			"subject_type":  ch.Subject.Type,
			"subject_id":    ch.Subject.ID,
			"permission":    ch.Permission,
			"resource_type": ch.Resource.Type,
			"resource_id":   ch.Resource.ID,
		}
		if ch.Trace {
			m["trace"] = true
		}
		if ch.Context != nil {
			m["context"] = ch.Context
		}
		apiChecks[i] = m
	}

	var resp struct {
		Results  []CheckResponse `json:"results"`
		Duration string          `json:"duration"`
	}
	if err := c.doRequest(ctx, http.MethodPost, "/v1/check/batch", map[string]interface{}{"checks": apiChecks}, &resp); err != nil {
		return nil, err
	}
	return resp.Results, nil
}

// Grant creates a relationship tuple (grants a permission).
func (c *Client) Grant(ctx context.Context, req GrantRequest) (*GrantResponse, error) {
	body := map[string]interface{}{
		"subject_type":  req.Subject.Type,
		"subject_id":    req.Subject.ID,
		"relation":      req.Relation,
		"resource_type": req.Resource.Type,
		"resource_id":   req.Resource.ID,
	}
	if req.Condition != nil {
		body["condition"] = req.Condition
	}

	var resp GrantResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/tuples", body, &resp); err != nil {
		return nil, err
	}

	// Invalidate cache on write
	if c.cache != nil {
		c.cache.clear()
	}

	return &resp, nil
}

// Revoke deletes a relationship tuple (revokes a permission).
func (c *Client) Revoke(ctx context.Context, req RevokeRequest) error {
	body := map[string]interface{}{
		"subject_type":  req.Subject.Type,
		"subject_id":    req.Subject.ID,
		"relation":      req.Relation,
		"resource_type": req.Resource.Type,
		"resource_id":   req.Resource.ID,
	}

	if err := c.doRequest(ctx, http.MethodDelete, "/v1/tuples", body, nil); err != nil {
		return err
	}

	if c.cache != nil {
		c.cache.clear()
	}
	return nil
}

// ListResources returns resources accessible by a subject.
func (c *Client) ListResources(ctx context.Context, req ListResourcesRequest) (*ListResourcesResponse, error) {
	body := map[string]interface{}{
		"subject_type":  req.Subject.Type,
		"subject_id":    req.Subject.ID,
		"permission":    req.Permission,
		"resource_type": req.ResourceType,
	}
	if req.Limit > 0 {
		body["limit"] = req.Limit
	}
	if req.Offset > 0 {
		body["offset"] = req.Offset
	}

	var resp ListResourcesResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/query/resources", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ListSubjects returns subjects that have a permission on a resource.
func (c *Client) ListSubjects(ctx context.Context, req ListSubjectsRequest) (*ListSubjectsResponse, error) {
	body := map[string]interface{}{
		"resource_type": req.Resource.Type,
		"resource_id":   req.Resource.ID,
		"permission":    req.Permission,
	}
	if req.SubjectType != "" {
		body["subject_type"] = req.SubjectType
	}
	if req.Limit > 0 {
		body["limit"] = req.Limit
	}
	if req.Offset > 0 {
		body["offset"] = req.Offset
	}

	var resp ListSubjectsResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/query/subjects", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// WhatCan returns all permissions a subject has on a resource.
func (c *Client) WhatCan(ctx context.Context, req WhatCanRequest) (*WhatCanResponse, error) {
	body := map[string]interface{}{
		"subject_type":  req.Subject.Type,
		"subject_id":    req.Subject.ID,
		"resource_type": req.Resource.Type,
		"resource_id":   req.Resource.ID,
	}

	var resp WhatCanResponse
	if err := c.doRequest(ctx, http.MethodPost, "/v1/query/what-can", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ClearCache clears the local decision cache.
func (c *Client) ClearCache() {
	if c.cache != nil {
		c.cache.clear()
	}
}

// CacheSize returns the current number of entries in the decision cache.
func (c *Client) CacheSize() int {
	if c.cache != nil {
		return c.cache.size()
	}
	return 0
}

func (c *Client) doRequest(ctx context.Context, method, path string, body interface{}, dest interface{}) error {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("authgraph: marshaling request: %w", err)
		}
		reqBody = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("authgraph: creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return &TimeoutError{Timeout: c.http.Timeout.String()}
		}
		return fmt.Errorf("authgraph: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return nil
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("authgraph: reading response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var apiErr struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(respBody, &apiErr) != nil {
			apiErr.Code = "UNKNOWN"
			apiErr.Message = string(respBody)
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Code:       apiErr.Code,
			Message:    apiErr.Message,
		}
	}

	if dest != nil {
		if err := json.Unmarshal(respBody, dest); err != nil {
			return fmt.Errorf("authgraph: decoding response: %w", err)
		}
	}
	return nil
}
