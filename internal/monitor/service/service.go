package service

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"example.com/xprob/internal/monitor"
)

var ErrNameRequired = errors.New("name is required")
var ErrTargetNotAllowed = errors.New("target is not allowed")

type Repository interface {
	Insert(ctx context.Context, m monitor.Monitor) (monitor.Monitor, error)
	FindByID(ctx context.Context, workspaceID string, id int) (monitor.Monitor, error)
	FindByWorkspaceID(ctx context.Context, workspaceID string) ([]monitor.Monitor, error)
}

type TargetPolicyReader interface {
	IsTargetAllowed(ctx context.Context, workspaceID, purpose, hostname string) (bool, error)
}

type Service struct {
	repo Repository
}

func New(repo Repository) *Service {
	return &Service{repo: repo}
}

func (s *Service) CreateDraft(ctx context.Context, workspaceID, name string) (monitor.Monitor, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return monitor.Monitor{}, ErrNameRequired
	}

	return s.repo.Insert(ctx, monitor.Monitor{
		WorkspaceID: workspaceID,
		Name:        name,
		Status:      monitor.StatusDraft,
	})
}

func (s *Service) GetMonitor(ctx context.Context, workspaceID string, id int) (monitor.Monitor, error) {
	return s.repo.FindByID(ctx, workspaceID, id)
}

func (s *Service) ListMonitors(ctx context.Context, workspaceID string) ([]monitor.Monitor, error) {
	return s.repo.FindByWorkspaceID(ctx, workspaceID)
}

func (s *Service) CheckDraftConfig(ctx context.Context, policies TargetPolicyReader, workspaceID string, cfg monitor.Config) (bool, error) {
	err := cfg.Validate()
	if err != nil {
		return false, err
	}
	u, err := url.Parse(cfg.TargetURL)
	if err != nil {
		return false, err
	}
	hostname, err := monitor.NormalizeHostname(u.Hostname())
	if err != nil {
		return false, err
	}
	result, err := policies.IsTargetAllowed(ctx, workspaceID, "probe", hostname)
	if err != nil {
		return false, err
	}
	if result == false {
		return false, ErrTargetNotAllowed
	}
	return true, nil
}
