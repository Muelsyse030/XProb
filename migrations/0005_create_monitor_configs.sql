ALTER TABLE monitors
    ADD COLUMN config_version INT UNSIGNED NULL,
    DROP INDEX idx_monitors_workspace_id,
    ADD UNIQUE KEY uq_monitors_workspace_id_id (workspace_id, id),
    ADD CONSTRAINT chk_monitors_config_version
        CHECK (config_version IS NULL OR config_version > 0);

CREATE TABLE monitor_configs (
    workspace_id VARCHAR(255) NOT NULL,
    monitor_id BIGINT NOT NULL,
    version INT UNSIGNED NOT NULL,
    target_url TEXT NOT NULL,
    interval_seconds SMALLINT UNSIGNED NOT NULL,
    timeout_seconds TINYINT UNSIGNED NOT NULL,
    PRIMARY KEY (workspace_id, monitor_id, version),
    CONSTRAINT fk_monitor_configs_monitor
        FOREIGN KEY (workspace_id, monitor_id)
        REFERENCES monitors (workspace_id, id),
    CONSTRAINT chk_monitor_configs_version
        CHECK (version > 0),
    CONSTRAINT chk_monitor_configs_interval
        CHECK (interval_seconds IN (60, 300, 900)),
    CONSTRAINT chk_monitor_configs_timeout
        CHECK (timeout_seconds BETWEEN 1 AND 30)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
