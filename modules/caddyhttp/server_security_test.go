package caddyhttp

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSecurityF01StrictSNIHostEmptyValues records the exact empty-name edge
// case in enforcementHandler. It does not by itself establish a TLS client
// authentication bypass; that requires listener-level policy-selection proof.
func TestSecurityF01StrictSNIHostEmptyValues(t *testing.T) {
	strict := true
	tests := []struct {
		name       string
		serverName string
		host       string
		wantNext   bool
	}{
		{name: "empty SNI and empty Host compare equal", serverName: "", host: "", wantNext: true},
		{name: "empty SNI and named Host are rejected", serverName: "", host: "restricted.example", wantNext: false},
		{name: "named SNI and empty Host are rejected", serverName: "restricted.example", host: "", wantNext: false},
		{name: "matching names are accepted", serverName: "restricted.example", host: "restricted.example", wantNext: true},
		{name: "case insensitive names are accepted", serverName: "RESTRICTED.example", host: "restricted.example", wantNext: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{StrictSNIHost: &strict}
			req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
			req.Host = tc.host
			req.TLS = &tls.ConnectionState{ServerName: tc.serverName}
			rec := httptest.NewRecorder()
			nextCalled := false
			next := HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				nextCalled = true
				return nil
			})

			err := s.enforcementHandler(rec, req, next)
			if nextCalled != tc.wantNext {
				t.Fatalf("next handler called = %v, want %v (SNI=%q Host=%q; err=%v)",
					nextCalled, tc.wantNext, tc.serverName, tc.host, err)
			}
			if tc.wantNext && err != nil {
				t.Fatalf("matching names unexpectedly rejected: %v", err)
			}
			if !tc.wantNext && err == nil {
				t.Fatal("mismatched names were not rejected")
			}
		})
	}
}
