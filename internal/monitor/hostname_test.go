package monitor

import (
	"strings"
	"testing"
)

func TestNormalizeHostname(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "ASCII hostname", input: "api.example.com", want: "api.example.com"},
		{name: "mixed case", input: "API.Example.COM", want: "api.example.com"},
		{name: "internationalized hostname", input: "例子.Example", want: "xn--fsqu00a.example"},
		{name: "already ASCII encoded", input: "XN--FSQU00A.Example", want: "xn--fsqu00a.example"},
		{name: "wildcard", input: "*.example.com", wantErr: true},
		{name: "full URL", input: "https://api.example.com/health", wantErr: true},
		{name: "hostname with a port", input: "api.example.com:443", wantErr: true},
		{name: "empty hostname", wantErr: true},
		{name: "empty label", input: "api..example.com", wantErr: true},
		{name: "label over 63 bytes", input: strings.Repeat("a", 64) + ".example.com", wantErr: true},
		{name: "hostname over 253 bytes", input: strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 62), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeHostname(tc.input)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("NormalizeHostname(%q) = (%q, %v), want (%q, error=%t)", tc.input, got, err, tc.want, tc.wantErr)
			}
		})
	}
}
