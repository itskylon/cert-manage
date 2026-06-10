package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/shared/kernel"
)

type EmployeeRepository struct {
	db *sql.DB
}

func NewEmployeeRepository(db *sql.DB) *EmployeeRepository {
	return &EmployeeRepository{db: db}
}

func (r *EmployeeRepository) Save(ctx context.Context, employee *domain.Employee) error {
	_, err := r.db.ExecContext(
		ctx,
		`INSERT INTO employees (employee_id, full_name, email, status)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   full_name = VALUES(full_name),
		   email = VALUES(email),
		   status = VALUES(status)`,
		employee.ID(),
		employee.FullName(),
		employee.Email(),
		string(employee.Status()),
	)
	if err != nil {
		return fmt.Errorf("save employee: %w", err)
	}

	return nil
}

func (r *EmployeeRepository) FindByID(ctx context.Context, id string) (*domain.Employee, error) {
	row := r.db.QueryRowContext(
		ctx,
		`SELECT employee_id, full_name, email, status
		 FROM employees
		 WHERE employee_id = ?`,
		id,
	)

	var employeeID, fullName, email, status string
	if err := row.Scan(&employeeID, &fullName, &email, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, kernel.ErrNotFound
		}
		return nil, fmt.Errorf("find employee by id: %w", err)
	}

	employee, err := domain.NewEmployee(employeeID, fullName, email)
	if err != nil {
		return nil, fmt.Errorf("rehydrate employee: %w", err)
	}

	switch domain.EmployeeStatus(status) {
	case domain.EmployeeStatusActive:
		employee.Activate()
	case domain.EmployeeStatusSuspended:
		employee.Suspend()
	case domain.EmployeeStatusTerminated:
		employee.Terminate()
	default:
		return nil, fmt.Errorf("unknown employee status %q", status)
	}

	return employee, nil
}

func (r *EmployeeRepository) List(ctx context.Context, filter domain.EmployeeFilter) ([]*domain.Employee, error) {
	query := `SELECT employee_id, full_name, email, status
		FROM employees
		WHERE 1=1`
	args := make([]any, 0, 2)
	if filter.Status != "" {
		query += ` AND status = ?`
		args = append(args, filter.Status)
	}
	if strings.TrimSpace(filter.Query) != "" {
		query += ` AND (
			LOWER(employee_id) LIKE ?
			OR LOWER(full_name) LIKE ?
			OR LOWER(email) LIKE ?
		)`
		search := "%" + strings.ToLower(strings.TrimSpace(filter.Query)) + "%"
		args = append(args, search, search, search)
	}
	query += ` ORDER BY employee_id ASC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list employees: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.Employee, 0)
	for rows.Next() {
		var employeeID, fullName, email, status string
		if err := rows.Scan(&employeeID, &fullName, &email, &status); err != nil {
			return nil, fmt.Errorf("scan employee: %w", err)
		}
		employee, err := domain.NewEmployee(employeeID, fullName, email)
		if err != nil {
			return nil, fmt.Errorf("rehydrate employee: %w", err)
		}
		switch domain.EmployeeStatus(status) {
		case domain.EmployeeStatusActive:
			employee.Activate()
		case domain.EmployeeStatusSuspended:
			employee.Suspend()
		case domain.EmployeeStatusTerminated:
			employee.Terminate()
		default:
			return nil, fmt.Errorf("unknown employee status %q", status)
		}
		result = append(result, employee)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate employees: %w", err)
	}
	return result, nil
}

type CertificateRepository struct {
	db *sql.DB
}

func NewCertificateRepository(db *sql.DB) *CertificateRepository {
	return &CertificateRepository{db: db}
}

func (r *CertificateRepository) Save(ctx context.Context, record *domain.CertificateRecord) error {
	var revokedAt any
	if record.RevokedAt() != nil {
		revokedAt = record.RevokedAt().UTC()
	}

	_, err := r.db.ExecContext(
		ctx,
		`INSERT INTO certificate_records (
		   certificate_id,
		   employee_id,
		   serial_number,
		   fingerprint,
		   issued_at,
		   expires_at,
		   revoked_at
		 )
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   employee_id = VALUES(employee_id),
		   issued_at = VALUES(issued_at),
		   expires_at = VALUES(expires_at),
		   revoked_at = VALUES(revoked_at)`,
		record.ID(),
		record.EmployeeID(),
		record.SerialNumber(),
		record.Fingerprint(),
		record.IssuedAt().UTC(),
		record.ExpiresAt().UTC(),
		revokedAt,
	)
	if err != nil {
		return fmt.Errorf("save certificate record: %w", err)
	}

	return nil
}

func (r *CertificateRepository) FindByFingerprint(ctx context.Context, fingerprint string) (*domain.CertificateRecord, error) {
	return r.findOne(
		ctx,
		`SELECT certificate_id, employee_id, serial_number, fingerprint, issued_at, expires_at, revoked_at
		 FROM certificate_records
		 WHERE fingerprint = ?`,
		fingerprint,
	)
}

func (r *CertificateRepository) FindBySerial(ctx context.Context, serial string) (*domain.CertificateRecord, error) {
	return r.findOne(
		ctx,
		`SELECT certificate_id, employee_id, serial_number, fingerprint, issued_at, expires_at, revoked_at
		 FROM certificate_records
		 WHERE serial_number = ?`,
		serial,
	)
}

func (r *CertificateRepository) List(ctx context.Context, filter domain.CertificateFilter) ([]*domain.CertificateRecord, error) {
	query := `SELECT certificate_id, employee_id, serial_number, fingerprint, issued_at, expires_at, revoked_at
		FROM certificate_records
		WHERE 1=1`
	args := make([]any, 0, 2)
	if filter.EmployeeID != "" {
		query += ` AND employee_id = ?`
		args = append(args, filter.EmployeeID)
	}
	if filter.Status != "" {
		if filter.Status == string(domain.CertificateStatusActive) {
			query += ` AND revoked_at IS NULL`
		}
		if filter.Status == string(domain.CertificateStatusRevoked) {
			query += ` AND revoked_at IS NOT NULL`
		}
	}
	query += ` ORDER BY issued_at DESC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificate records: %w", err)
	}
	defer rows.Close()

	result := make([]*domain.CertificateRecord, 0)
	for rows.Next() {
		record, err := r.scanRecord(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificate records: %w", err)
	}
	return result, nil
}

func (r *CertificateRepository) findOne(ctx context.Context, query, arg string) (*domain.CertificateRecord, error) {
	row := r.db.QueryRowContext(ctx, query, arg)

	record, err := r.scanRecord(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, kernel.ErrNotFound
		}
		return nil, err
	}
	return record, nil
}

type recordScanner interface {
	Scan(dest ...any) error
}

func (r *CertificateRepository) scanRecord(row recordScanner) (*domain.CertificateRecord, error) {

	var (
		certificateID string
		employeeID    string
		serialNumber  string
		fingerprint   string
		issuedAt      time.Time
		expiresAt     time.Time
		revokedAt     sql.NullTime
	)
	if err := row.Scan(&certificateID, &employeeID, &serialNumber, &fingerprint, &issuedAt, &expiresAt, &revokedAt); err != nil {
		return nil, fmt.Errorf("scan certificate record: %w", err)
	}

	record, err := domain.NewCertificateRecord(
		certificateID,
		employeeID,
		serialNumber,
		fingerprint,
		issuedAt.UTC(),
		expiresAt.UTC(),
	)
	if err != nil {
		return nil, fmt.Errorf("rehydrate certificate record: %w", err)
	}

	if revokedAt.Valid {
		if err := record.Revoke(revokedAt.Time.UTC()); err != nil {
			return nil, fmt.Errorf("rehydrate revoked certificate record: %w", err)
		}
	}

	return record, nil
}
