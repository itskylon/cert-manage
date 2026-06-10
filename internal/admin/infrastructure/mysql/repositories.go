package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"certificate-platform/internal/admin/domain"
	"certificate-platform/internal/shared/kernel"
)

type AdminAccountRepository struct {
	db *sql.DB
}

func NewAdminAccountRepository(db *sql.DB) *AdminAccountRepository {
	return &AdminAccountRepository{db: db}
}

func (r *AdminAccountRepository) Save(ctx context.Context, account *domain.AdminAccount) error {
	roleIDsJSON, err := json.Marshal(account.RoleIDs())
	if err != nil {
		return fmt.Errorf("marshal admin role ids: %w", err)
	}

	_, err = r.db.ExecContext(
		ctx,
		`INSERT INTO admin_accounts (
			username,
			password_hash,
			password_salt,
			display_name,
			email,
			locale,
			status,
			role_ids_json,
			last_certificate_id,
			last_certificate_fingerprint
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			password_hash = VALUES(password_hash),
			password_salt = VALUES(password_salt),
			display_name = VALUES(display_name),
			email = VALUES(email),
			locale = VALUES(locale),
			status = VALUES(status),
			role_ids_json = VALUES(role_ids_json),
			last_certificate_id = VALUES(last_certificate_id),
			last_certificate_fingerprint = VALUES(last_certificate_fingerprint)`,
		account.Username(),
		account.PasswordHash(),
		account.PasswordSalt(),
		account.DisplayName(),
		account.Email(),
		account.Locale(),
		string(account.Status()),
		string(roleIDsJSON),
		account.LastCertificateID(),
		account.LastCertificateFingerprint(),
	)
	if err != nil {
		return fmt.Errorf("save admin account: %w", err)
	}
	return nil
}

func (r *AdminAccountRepository) FindByUsername(ctx context.Context, username string) (*domain.AdminAccount, error) {
	row := r.db.QueryRowContext(
		ctx,
		`SELECT username, password_hash, password_salt, display_name, email, locale, status, role_ids_json, last_certificate_id, last_certificate_fingerprint
		 FROM admin_accounts
		 WHERE username = ?`,
		username,
	)

	var (
		dbUsername        string
		passwordHash      string
		passwordSalt      string
		displayName       string
		email             string
		locale            string
		status            string
		roleIDsJSON       string
		lastCertificateID sql.NullString
		lastFingerprint   sql.NullString
		roleIDs           []string
	)
	if err := row.Scan(&dbUsername, &passwordHash, &passwordSalt, &displayName, &email, &locale, &status, &roleIDsJSON, &lastCertificateID, &lastFingerprint); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, kernel.ErrNotFound
		}
		return nil, fmt.Errorf("find admin account: %w", err)
	}
	if err := json.Unmarshal([]byte(roleIDsJSON), &roleIDs); err != nil {
		return nil, fmt.Errorf("unmarshal admin role ids: %w", err)
	}

	account, err := domain.NewAdminAccount(dbUsername, passwordHash, passwordSalt, displayName, email, locale, roleIDs)
	if err != nil {
		return nil, fmt.Errorf("rehydrate admin account: %w", err)
	}
	if status == string(domain.AccountStatusDisabled) {
		account.Disable()
	}
	if lastCertificateID.Valid || lastFingerprint.Valid {
		account.MarkCertificate(lastCertificateID.String, lastFingerprint.String)
	}
	return account, nil
}

func (r *AdminAccountRepository) List(ctx context.Context) ([]*domain.AdminAccount, error) {
	rows, err := r.db.QueryContext(
		ctx,
		`SELECT username, password_hash, password_salt, display_name, email, locale, status, role_ids_json, last_certificate_id, last_certificate_fingerprint
		 FROM admin_accounts
		 ORDER BY username ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list admin accounts: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.AdminAccount, 0)
	for rows.Next() {
		var (
			username          string
			passwordHash      string
			passwordSalt      string
			displayName       string
			email             string
			locale            string
			status            string
			roleIDsJSON       string
			lastCertificateID sql.NullString
			lastFingerprint   sql.NullString
			roleIDs           []string
		)
		if err := rows.Scan(&username, &passwordHash, &passwordSalt, &displayName, &email, &locale, &status, &roleIDsJSON, &lastCertificateID, &lastFingerprint); err != nil {
			return nil, fmt.Errorf("scan admin account: %w", err)
		}
		if err := json.Unmarshal([]byte(roleIDsJSON), &roleIDs); err != nil {
			return nil, fmt.Errorf("unmarshal admin role ids: %w", err)
		}
		account, err := domain.NewAdminAccount(username, passwordHash, passwordSalt, displayName, email, locale, roleIDs)
		if err != nil {
			return nil, fmt.Errorf("rehydrate admin account: %w", err)
		}
		if status == string(domain.AccountStatusDisabled) {
			account.Disable()
		}
		if lastCertificateID.Valid || lastFingerprint.Valid {
			account.MarkCertificate(lastCertificateID.String, lastFingerprint.String)
		}
		result = append(result, account)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate admin accounts: %w", err)
	}
	return result, nil
}

type RoleRepository struct {
	db *sql.DB
}

func NewRoleRepository(db *sql.DB) *RoleRepository {
	return &RoleRepository{db: db}
}

func (r *RoleRepository) Save(ctx context.Context, role *domain.Role) error {
	permissionsJSON, err := json.Marshal(role.Permissions())
	if err != nil {
		return fmt.Errorf("marshal role permissions: %w", err)
	}
	_, err = r.db.ExecContext(
		ctx,
		`INSERT INTO admin_roles (role_id, name, permissions_json, is_system)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		 	name = VALUES(name),
		 	permissions_json = VALUES(permissions_json),
		 	is_system = VALUES(is_system)`,
		role.ID(),
		role.Name(),
		string(permissionsJSON),
		role.IsSystem(),
	)
	if err != nil {
		return fmt.Errorf("save admin role: %w", err)
	}
	return nil
}

func (r *RoleRepository) FindByID(ctx context.Context, id string) (*domain.Role, error) {
	row := r.db.QueryRowContext(
		ctx,
		`SELECT role_id, name, permissions_json, is_system
		 FROM admin_roles
		 WHERE role_id = ?`,
		id,
	)

	var (
		roleID          string
		name            string
		permissionsJSON string
		system          bool
		permissions     []string
	)
	if err := row.Scan(&roleID, &name, &permissionsJSON, &system); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, kernel.ErrNotFound
		}
		return nil, fmt.Errorf("find admin role: %w", err)
	}
	if err := json.Unmarshal([]byte(permissionsJSON), &permissions); err != nil {
		return nil, fmt.Errorf("unmarshal role permissions: %w", err)
	}
	role, err := domain.NewRole(roleID, name, permissions, system)
	if err != nil {
		return nil, fmt.Errorf("rehydrate admin role: %w", err)
	}
	return role, nil
}

func (r *RoleRepository) List(ctx context.Context) ([]*domain.Role, error) {
	rows, err := r.db.QueryContext(
		ctx,
		`SELECT role_id, name, permissions_json, is_system
		 FROM admin_roles
		 ORDER BY role_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list admin roles: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.Role, 0)
	for rows.Next() {
		var (
			roleID          string
			name            string
			permissionsJSON string
			system          bool
			permissions     []string
		)
		if err := rows.Scan(&roleID, &name, &permissionsJSON, &system); err != nil {
			return nil, fmt.Errorf("scan admin role: %w", err)
		}
		if err := json.Unmarshal([]byte(permissionsJSON), &permissions); err != nil {
			return nil, fmt.Errorf("unmarshal role permissions: %w", err)
		}
		role, err := domain.NewRole(roleID, name, permissions, system)
		if err != nil {
			return nil, fmt.Errorf("rehydrate admin role: %w", err)
		}
		result = append(result, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate admin roles: %w", err)
	}
	return result, nil
}

type AdminCertificateRepository struct {
	db *sql.DB
}

func NewAdminCertificateRepository(db *sql.DB) *AdminCertificateRepository {
	return &AdminCertificateRepository{db: db}
}

func (r *AdminCertificateRepository) Save(ctx context.Context, certificate *domain.AdminCertificate) error {
	var revokedAt any
	if certificate.RevokedAt() != nil {
		revokedAt = certificate.RevokedAt().UTC()
	}

	_, err := r.db.ExecContext(
		ctx,
		`INSERT INTO admin_certificates (
			certificate_id,
			username,
			serial_number,
			fingerprint,
			issued_at,
			expires_at,
			revoked_at,
			certificate_pem,
			private_key_pem,
			root_ca_pem,
			subject_uri
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			username = VALUES(username),
			issued_at = VALUES(issued_at),
			expires_at = VALUES(expires_at),
			revoked_at = VALUES(revoked_at),
			certificate_pem = VALUES(certificate_pem),
			private_key_pem = VALUES(private_key_pem),
			root_ca_pem = VALUES(root_ca_pem),
			subject_uri = VALUES(subject_uri)`,
		certificate.ID(),
		certificate.Username(),
		certificate.SerialNumber(),
		certificate.Fingerprint(),
		certificate.IssuedAt().UTC(),
		certificate.ExpiresAt().UTC(),
		revokedAt,
		certificate.CertificatePEM(),
		certificate.KeyPEM(),
		certificate.RootCAPEM(),
		certificate.SubjectURI(),
	)
	if err != nil {
		return fmt.Errorf("save admin certificate: %w", err)
	}
	return nil
}

func (r *AdminCertificateRepository) FindByID(ctx context.Context, id string) (*domain.AdminCertificate, error) {
	return r.findOne(
		ctx,
		`SELECT certificate_id, username, serial_number, fingerprint, issued_at, expires_at, revoked_at, certificate_pem, private_key_pem, root_ca_pem, subject_uri
		 FROM admin_certificates
		 WHERE certificate_id = ?`,
		id,
	)
}

func (r *AdminCertificateRepository) FindByFingerprint(ctx context.Context, fingerprint string) (*domain.AdminCertificate, error) {
	return r.findOne(
		ctx,
		`SELECT certificate_id, username, serial_number, fingerprint, issued_at, expires_at, revoked_at, certificate_pem, private_key_pem, root_ca_pem, subject_uri
		 FROM admin_certificates
		 WHERE fingerprint = ?`,
		fingerprint,
	)
}

func (r *AdminCertificateRepository) List(ctx context.Context, filter domain.AdminCertificateFilter) ([]*domain.AdminCertificate, error) {
	query := `SELECT certificate_id, username, serial_number, fingerprint, issued_at, expires_at, revoked_at, certificate_pem, private_key_pem, root_ca_pem, subject_uri
		FROM admin_certificates
		WHERE 1=1`
	args := make([]any, 0, 2)
	if filter.Username != "" {
		query += ` AND username = ?`
		args = append(args, filter.Username)
	}
	if filter.Status != "" {
		if filter.Status == string(domain.AdminCertificateStatusActive) {
			query += ` AND revoked_at IS NULL`
		}
		if filter.Status == string(domain.AdminCertificateStatusRevoked) {
			query += ` AND revoked_at IS NOT NULL`
		}
	}
	query += ` ORDER BY issued_at DESC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list admin certificates: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.AdminCertificate, 0)
	for rows.Next() {
		record, err := scanAdminCertificate(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate admin certificates: %w", err)
	}
	return result, nil
}

func (r *AdminCertificateRepository) findOne(ctx context.Context, query string, arg string) (*domain.AdminCertificate, error) {
	row := r.db.QueryRowContext(ctx, query, arg)
	record, err := scanAdminCertificate(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, kernel.ErrNotFound
		}
		return nil, err
	}
	return record, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAdminCertificate(scanner rowScanner) (*domain.AdminCertificate, error) {
	var (
		certificateID string
		username      string
		serialNumber  string
		fingerprint   string
		issuedAt      time.Time
		expiresAt     time.Time
		revokedAt     sql.NullTime
		certPEM       string
		keyPEM        string
		rootCAPEM     string
		subjectURI    string
	)
	if err := scanner.Scan(&certificateID, &username, &serialNumber, &fingerprint, &issuedAt, &expiresAt, &revokedAt, &certPEM, &keyPEM, &rootCAPEM, &subjectURI); err != nil {
		return nil, fmt.Errorf("scan admin certificate: %w", err)
	}
	record, err := domain.NewAdminCertificate(
		certificateID,
		username,
		serialNumber,
		fingerprint,
		issuedAt.UTC(),
		expiresAt.UTC(),
		certPEM,
		keyPEM,
		rootCAPEM,
		subjectURI,
	)
	if err != nil {
		return nil, fmt.Errorf("rehydrate admin certificate: %w", err)
	}
	if revokedAt.Valid {
		if err := record.Revoke(revokedAt.Time.UTC()); err != nil {
			return nil, fmt.Errorf("rehydrate revoked admin certificate: %w", err)
		}
	}
	return record, nil
}

type AuditRepository struct {
	db *sql.DB
}

func NewAuditRepository(db *sql.DB) *AuditRepository {
	return &AuditRepository{db: db}
}

func (r *AuditRepository) Append(ctx context.Context, entry *domain.AuditEntry) error {
	_, err := r.db.ExecContext(
		ctx,
		`INSERT INTO admin_audit_logs (
			audit_id,
			actor,
			action,
			resource_type,
			resource_id,
			message_zh,
			message_en,
			occurred_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID(),
		entry.Actor(),
		entry.Action(),
		entry.ResourceType(),
		entry.ResourceID(),
		entry.MessageZH(),
		entry.MessageEN(),
		entry.OccurredAt().UTC(),
	)
	if err != nil {
		return fmt.Errorf("append admin audit log: %w", err)
	}
	return nil
}

func (r *AuditRepository) List(ctx context.Context, filter domain.AuditFilter) ([]*domain.AuditEntry, error) {
	query := `SELECT audit_id, actor, action, resource_type, resource_id, message_zh, message_en, occurred_at
		FROM admin_audit_logs
		WHERE 1=1`
	args := make([]any, 0, 2)
	if filter.Actor != "" {
		query += ` AND actor = ?`
		args = append(args, filter.Actor)
	}
	if filter.Action != "" {
		query += ` AND action = ?`
		args = append(args, filter.Action)
	}
	query += ` ORDER BY occurred_at DESC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list admin audit logs: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.AuditEntry, 0)
	for rows.Next() {
		var (
			id           string
			actor        string
			action       string
			resourceType string
			resourceID   string
			messageZH    string
			messageEN    string
			occurredAt   time.Time
		)
		if err := rows.Scan(&id, &actor, &action, &resourceType, &resourceID, &messageZH, &messageEN, &occurredAt); err != nil {
			return nil, fmt.Errorf("scan admin audit log: %w", err)
		}
		entry, err := domain.NewAuditEntry(id, actor, action, resourceType, resourceID, messageZH, messageEN, occurredAt.UTC())
		if err != nil {
			return nil, fmt.Errorf("rehydrate admin audit log: %w", err)
		}
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate admin audit logs: %w", err)
	}
	return result, nil
}
