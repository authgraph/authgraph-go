package authgraph

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClient_Check_Allowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/check" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "ag_test" {
			t.Errorf("missing API key header")
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"allowed":  true,
			"duration": "1ms",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	result, err := client.Check(context.Background(), CheckRequest{
		Subject:    Subject{Type: "user", ID: "alice"},
		Permission: "read",
		Resource:   Resource{Type: "document", ID: "doc1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Allowed {
		t.Error("expected allowed=true")
	}
	if result.Cached {
		t.Error("first call should not be cached")
	}
}

func TestClient_Check_Denied(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"allowed":  false,
			"duration": "2ms",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	result, err := client.Check(context.Background(), CheckRequest{
		Subject:    Subject{Type: "user", ID: "bob"},
		Permission: "write",
		Resource:   Resource{Type: "document", ID: "doc1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Allowed {
		t.Error("expected allowed=false")
	}
}

func TestClient_Check_Cached(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(map[string]interface{}{
			"allowed":  true,
			"duration": "1ms",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	req := CheckRequest{
		Subject:    Subject{Type: "user", ID: "alice"},
		Permission: "read",
		Resource:   Resource{Type: "document", ID: "doc1"},
	}

	// First call
	r1, _ := client.Check(context.Background(), req)
	if r1.Cached {
		t.Error("first call should not be cached")
	}

	// Second call (should be cached)
	r2, _ := client.Check(context.Background(), req)
	if !r2.Cached {
		t.Error("second call should be cached")
	}
	if !r2.Allowed {
		t.Error("cached result should be allowed=true")
	}
	if calls != 1 {
		t.Errorf("expected 1 API call, got %d", calls)
	}
}

func TestClient_Grant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/tuples" {
			t.Errorf("unexpected: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":            "tpl_123",
			"subject_type":  "user",
			"subject_id":    "alice",
			"relation":      "reader",
			"resource_type": "document",
			"resource_id":   "doc1",
			"created_at":    "2026-06-09T00:00:00Z",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Grant(context.Background(), GrantRequest{
		Subject:  Subject{Type: "user", ID: "alice"},
		Relation: "reader",
		Resource: Resource{Type: "document", ID: "doc1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != "tpl_123" {
		t.Errorf("expected id tpl_123, got %s", resp.ID)
	}
}

func TestClient_Revoke(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "DELETE" || r.URL.Path != "/v1/tuples" {
			t.Errorf("unexpected: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	err = client.Revoke(context.Background(), RevokeRequest{
		Subject:  Subject{Type: "user", ID: "alice"},
		Relation: "reader",
		Resource: Resource{Type: "document", ID: "doc1"},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestClient_WhatCan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"permissions": []string{"read", "write"},
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.WhatCan(context.Background(), WhatCanRequest{
		Subject:  Subject{Type: "user", ID: "alice"},
		Resource: Resource{Type: "document", ID: "doc1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Permissions) != 2 {
		t.Errorf("expected 2 permissions, got %d", len(resp.Permissions))
	}
}

func TestClient_APIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"code":    "VALIDATION_ERROR",
			"message": "subject_type is required",
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Check(context.Background(), CheckRequest{
		Subject:    Subject{Type: "", ID: ""},
		Permission: "read",
		Resource:   Resource{Type: "doc", ID: "1"},
	})
	if err == nil {
		t.Fatal("expected error")
	}
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("expected *APIError, got %T", err)
	}
	if apiErr.StatusCode != 422 {
		t.Errorf("expected 422, got %d", apiErr.StatusCode)
	}
	if apiErr.Code != "VALIDATION_ERROR" {
		t.Errorf("expected VALIDATION_ERROR, got %s", apiErr.Code)
	}
}

func TestClient_Config_Validation(t *testing.T) {
	t.Run("missing base url", func(t *testing.T) {
		_, err := NewClient(Config{BaseURL: "", APIKey: "ag_test"})
		if err == nil {
			t.Error("expected error")
		}
	})

	t.Run("missing api key", func(t *testing.T) {
		_, err := NewClient(Config{BaseURL: "https://api.authgraph.dev", APIKey: ""})
		if err == nil {
			t.Error("expected error")
		}
	})
}

func TestClient_CacheDisabled(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(map[string]interface{}{
			"allowed":  true,
			"duration": "1ms",
		})
	}))
	defer server.Close()

	disabled := false
	client, _ := NewClient(Config{BaseURL: server.URL, APIKey: "ag_test", CacheEnabled: &disabled})

	req := CheckRequest{
		Subject:    Subject{Type: "user", ID: "alice"},
		Permission: "read",
		Resource:   Resource{Type: "doc", ID: "1"},
	}

	client.Check(context.Background(), req)
	client.Check(context.Background(), req)

	if calls != 2 {
		t.Errorf("expected 2 API calls with cache disabled, got %d", calls)
	}
}
