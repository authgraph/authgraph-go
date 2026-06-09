// Package authgraph provides a Go client for the Authgraph permission engine.
//
// # Quick Start
//
//	client, err := authgraph.NewClient(authgraph.Config{
//		BaseURL: "https://api.authgraph.dev",
//		APIKey:  "ag_...",
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	result, err := client.Check(ctx, authgraph.CheckRequest{
//		Subject:    authgraph.Subject{Type: "user", ID: "alice"},
//		Permission: "read",
//		Resource:   authgraph.Resource{Type: "document", ID: "doc1"},
//	})
//	fmt.Println(result.Allowed) // true
package authgraph
