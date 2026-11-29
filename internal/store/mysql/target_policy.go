package mysql

import (
	"context"
	"errors"

	"gorm.io/gorm"
)

func (r *Repository) IsTargetAllowed(ctx context.Context, workspaceID, purpose, hostname string) (bool, error) {
	var policy struct {
		Enabled bool
	}

	err := r.db.WithContext(ctx).Table("target_policies").
		Select("enabled").
		Where("workspace_id = ? AND purpose = ? AND hostname = ?", workspaceID, purpose, []byte(hostname)).
		Take(&policy).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return policy.Enabled, nil
}
