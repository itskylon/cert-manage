package mysql

import (
	"context"
	"database/sql"
	"fmt"
)

func Bootstrap(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS employees (
			employee_id VARCHAR(64) PRIMARY KEY,
			full_name VARCHAR(255) NOT NULL,
			email VARCHAR(255) NOT NULL,
			status VARCHAR(32) NOT NULL,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
			updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`CREATE TABLE IF NOT EXISTS certificate_records (
			certificate_id VARCHAR(64) PRIMARY KEY,
			employee_id VARCHAR(64) NOT NULL,
			serial_number VARCHAR(255) NOT NULL UNIQUE,
			fingerprint VARCHAR(128) NOT NULL UNIQUE,
			issued_at DATETIME(6) NOT NULL,
			expires_at DATETIME(6) NOT NULL,
			revoked_at DATETIME(6) NULL,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
			updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
			CONSTRAINT fk_certificate_employee
				FOREIGN KEY (employee_id) REFERENCES employees(employee_id)
				ON UPDATE CASCADE
				ON DELETE RESTRICT
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`CREATE TABLE IF NOT EXISTS admin_roles (
			role_id VARCHAR(64) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			permissions_json JSON NOT NULL,
			is_system BOOLEAN NOT NULL DEFAULT FALSE,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
			updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`CREATE TABLE IF NOT EXISTS admin_accounts (
			username VARCHAR(128) PRIMARY KEY,
			password_hash VARCHAR(128) NOT NULL,
			password_salt VARCHAR(64) NOT NULL,
			display_name VARCHAR(255) NOT NULL,
			email VARCHAR(255) NOT NULL,
			locale VARCHAR(16) NOT NULL,
			status VARCHAR(32) NOT NULL,
			role_ids_json JSON NOT NULL,
			last_certificate_id VARCHAR(64) NULL,
			last_certificate_fingerprint VARCHAR(128) NULL,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
			updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`CREATE TABLE IF NOT EXISTS admin_certificates (
			certificate_id VARCHAR(64) PRIMARY KEY,
			username VARCHAR(128) NOT NULL,
			serial_number VARCHAR(255) NOT NULL UNIQUE,
			fingerprint VARCHAR(128) NOT NULL UNIQUE,
			issued_at DATETIME(6) NOT NULL,
			expires_at DATETIME(6) NOT NULL,
			revoked_at DATETIME(6) NULL,
			certificate_pem MEDIUMTEXT NOT NULL,
			private_key_pem MEDIUMTEXT NOT NULL,
			root_ca_pem MEDIUMTEXT NOT NULL,
			subject_uri VARCHAR(255) NOT NULL,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
			updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
			CONSTRAINT fk_admin_certificate_account
				FOREIGN KEY (username) REFERENCES admin_accounts(username)
				ON UPDATE CASCADE
				ON DELETE RESTRICT
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
		`CREATE TABLE IF NOT EXISTS admin_audit_logs (
			audit_id VARCHAR(64) PRIMARY KEY,
			actor VARCHAR(128) NOT NULL,
			action VARCHAR(128) NOT NULL,
			resource_type VARCHAR(64) NOT NULL,
			resource_id VARCHAR(128) NOT NULL,
			message_zh TEXT NOT NULL,
			message_en TEXT NOT NULL,
			occurred_at DATETIME(6) NOT NULL,
			created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci`,
	}

	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("bootstrap schema: %w", err)
		}
	}

	return nil
}
