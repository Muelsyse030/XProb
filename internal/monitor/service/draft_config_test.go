package service_test

import (
	"context"
	"errors"
	"testing"

	"example.com/xprob/internal/monitor"
	"example.com/xprob/internal/monitor/service"
)

type targetPolicyReaderFunc func(context.Context, string, string, string) (bool, error)

func (f targetPolicyReaderFunc) IsTargetAllowed(ctx context.Context, workspaceID, purpose, hostname string) (bool, error) {
	return f(ctx, workspaceID, purpose, hostname)
}

func TestCheckDraftConfigValidatesBeforeLookup(t *testing.T) {
	svc := service.New(nil)
	cases := []struct {
		name string
		url  string
	}{
		{name: "invalid scheme", url: "http://api.example.com/health"},
		{name: "invalid hostname", url: "https://api..example.com/health"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policies := targetPolicyReaderFunc(func(context.Context, string, string, string) (bool, error) {
				t.Fatal("invalid config reached the policy reader")
				return false, nil
			})
			cfg := monitor.Config{TargetURL: tc.url, IntervalSeconds: 60, TimeoutSeconds: 10}
			allowed, err := svc.CheckDraftConfig(t.Context(), policies, "demo", cfg)
			if allowed || err == nil || errors.Is(err, service.ErrTargetNotAllowed) {
				t.Errorf("CheckDraftConfig = (%t, %v), want a configuration error", allowed, err)
			}
		})
	}
}

func TestCheckDraftConfigChecksProbePolicy(t *testing.T) {
	svc := service.New(nil)
	lookupErr := errors.New("policy lookup failed")
	cases := []struct {
		name        string
		url         string
		wantHost    string
		repoAllowed bool
		repoErr     error
		wantErr     error
	}{
		{name: "allowed", url: "https://API.Example.com:443/health?region=hk", wantHost: "api.example.com", repoAllowed: true},
		{name: "internationalized hostname", url: "https://例子.Example/health", wantHost: "xn--fsqu00a.example", repoAllowed: true},
		{name: "not allowed", url: "https://api.example.com/health", wantHost: "api.example.com", wantErr: service.ErrTargetNotAllowed},
		{name: "lookup fails", url: "https://api.example.com/health", wantHost: "api.example.com", repoErr: lookupErr, wantErr: lookupErr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			calls := 0
			policies := targetPolicyReaderFunc(func(gotCtx context.Context, workspaceID, purpose, hostname string) (bool, error) {
				calls++
				if gotCtx != ctx {
					t.Error("policy reader did not receive the request context")
				}
				if workspaceID != "demo" || purpose != "probe" || hostname != tc.wantHost {
					t.Errorf("policy lookup = (%q, %q, %q), want (demo, probe, %s)", workspaceID, purpose, hostname, tc.wantHost)
				}
				return tc.repoAllowed, tc.repoErr
			})
			cfg := monitor.Config{TargetURL: tc.url, IntervalSeconds: 60, TimeoutSeconds: 10}
			allowed, err := svc.CheckDraftConfig(ctx, policies, "demo", cfg)
			if allowed != (tc.wantErr == nil) || !errors.Is(err, tc.wantErr) {
				t.Errorf("CheckDraftConfig = (%t, %v), want (%t, %v)", allowed, err, tc.wantErr == nil, tc.wantErr)
			}
			if calls != 1 {
				t.Errorf("policy lookup called %d times, want 1", calls)
			}
		})
	}
}
