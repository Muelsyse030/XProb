CREATE TABLE target_policies (
    workspace_id VARCHAR(255) NOT NULL,
    purpose VARCHAR(16) NOT NULL,
    hostname VARBINARY(253) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_basis TEXT NOT NULL,
    PRIMARY KEY (workspace_id, purpose, hostname),
    CONSTRAINT fk_target_policies_workspace
        FOREIGN KEY (workspace_id) REFERENCES workspaces (id),
    CONSTRAINT chk_target_policies_purpose
        CHECK (purpose IN ('probe', 'webhook')),
    CONSTRAINT chk_target_policies_hostname
        CHECK (OCTET_LENGTH(hostname) > 0),
    CONSTRAINT chk_target_policies_enabled
        CHECK (enabled IN (0, 1)),
    CONSTRAINT chk_target_policies_authorization_basis
        CHECK (CHAR_LENGTH(TRIM(authorization_basis)) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
