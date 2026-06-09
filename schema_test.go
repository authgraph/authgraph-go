package authgraph

import "testing"

func TestParseSubject(t *testing.T) {
	tests := []struct {
		input   string
		want    Subject
		wantErr bool
	}{
		{input: "user:alice", want: Subject{Type: "user", ID: "alice"}},
		{input: "group:admins", want: Subject{Type: "group", ID: "admins"}},
		{input: "agent:bot-123", want: Subject{Type: "agent", ID: "bot-123"}},
		{input: "user:org/alice", want: Subject{Type: "user", ID: "org/alice"}},
		{input: "", wantErr: true},
		{input: "nocolon", wantErr: true},
		{input: ":notype", wantErr: true},
		{input: "noid:", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseSubject(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error for %q", tt.input)
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if got != tt.want {
				t.Errorf("ParseSubject(%q) = %+v, want %+v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseResource(t *testing.T) {
	tests := []struct {
		input   string
		want    Resource
		wantErr bool
	}{
		{input: "document:readme", want: Resource{Type: "document", ID: "readme"}},
		{input: "project:main", want: Resource{Type: "project", ID: "main"}},
		{input: "file:path/to/file.txt", want: Resource{Type: "file", ID: "path/to/file.txt"}},
		{input: "", wantErr: true},
		{input: "nocolon", wantErr: true},
		{input: ":notype", wantErr: true},
		{input: "noid:", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseResource(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error for %q", tt.input)
				}
				return
			}
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if got != tt.want {
				t.Errorf("ParseResource(%q) = %+v, want %+v", tt.input, got, tt.want)
			}
		})
	}
}
