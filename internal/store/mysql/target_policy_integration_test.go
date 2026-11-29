package mysql

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
)

func TestIsTargetAllowed(t *testing.T) {
	ctx, repo := newTestRepository(t)
	prefix := "test-target-policy-" + rand.Text()
	workspaceID, otherWorkspaceID := prefix+"-demo", prefix+"-ops"

	workspaces := []map[string]any{
		{"id": workspaceID, "name": "Demo"},
		{"id": otherWorkspaceID, "name": "Ops"},
	}
	if err := repo.db.Table("workspaces").Create(workspaces).Error; err != nil {
		t.Fatalf("create test workspaces: %v", err)
	}

	const host = "api.example.com"
	policies := []map[string]any{
		{
			"workspace_id": workspaceID, "purpose": "probe",
			"hostname": []byte(host), "enabled": true, "authorization_basis": "Test approval",
		},
		{
			"workspace_id": workspaceID, "purpose": "probe",
			"hostname": []byte("paused.example.com"), "enabled": false, "authorization_basis": "Test approval",
		},
		{
			"workspace_id": workspaceID, "purpose": "webhook",
			"hostname": []byte("hooks.example.com"), "enabled": true, "authorization_basis": "Test approval",
		},
	}
	if err := repo.db.Table("target_policies").Create(policies).Error; err != nil {
		t.Fatalf("create test target policies: %v", err)
	}

	cases := []struct {
		name        string
		workspaceID string
		purpose     string
		hostname    string
		want        bool
	}{
		{name: "enabled probe", workspaceID: workspaceID, purpose: "probe", hostname: host, want: true},
		{name: "enabled webhook", workspaceID: workspaceID, purpose: "webhook", hostname: "hooks.example.com", want: true},
		{name: "disabled policy", workspaceID: workspaceID, purpose: "probe", hostname: "paused.example.com"},
		{name: "other workspace", workspaceID: otherWorkspaceID, purpose: "probe", hostname: host},
		{name: "other purpose", workspaceID: workspaceID, purpose: "webhook", hostname: host},
		{name: "subdomain", workspaceID: workspaceID, purpose: "probe", hostname: "dev.api.example.com"},
		{name: "different host case", workspaceID: workspaceID, purpose: "probe", hostname: "API.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := repo.IsTargetAllowed(ctx, tc.workspaceID, tc.purpose, tc.hostname)
			if err != nil || got != tc.want {
				t.Errorf("IsTargetAllowed = (%t, %v), want (%t, nil)", got, err, tc.want)
			}
		})
	}

	t.Run("canceled lookup", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		got, err := repo.IsTargetAllowed(canceled, workspaceID, "probe", host)
		if got || !errors.Is(err, context.Canceled) {
			t.Errorf("IsTargetAllowed = (%t, %v), want (false, context.Canceled)", got, err)
		}
	})
}
