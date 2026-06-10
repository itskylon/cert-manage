package application

import (
	"context"
	"errors"
	"time"

	"certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/shared/kernel"
	"certificate-platform/internal/shared/pki"
)

type CertificateAuthority interface {
	IssueEmployeeCertificate(pki.EmployeeCertificateRequest) (pki.IssuedCertificate, error)
}

type Service struct {
	employees    domain.EmployeeRepository
	certificates domain.CertificateRepository
	authority    CertificateAuthority
	clock        kernel.Clock
}

func NewService(
	employees domain.EmployeeRepository,
	certificates domain.CertificateRepository,
	authority CertificateAuthority,
	clock kernel.Clock,
) *Service {
	return &Service{
		employees:    employees,
		certificates: certificates,
		authority:    authority,
		clock:        clock,
	}
}

type RegisterEmployeeCommand struct {
	EmployeeID string
	FullName   string
	Email      string
}

type IssueEmployeeCertificateCommand struct {
	EmployeeID string
}

type RevokeCertificateCommand struct {
	Fingerprint string
}

type ListEmployeesQuery struct {
	Query  string
	Status string
}

type ListCertificatesQuery struct {
	EmployeeID string
	Status     string
}

type EmployeeDTO struct {
	EmployeeID string `json:"employee_id"`
	FullName   string `json:"full_name"`
	Email      string `json:"email"`
	Status     string `json:"status"`
}

type CertificateRecordDTO struct {
	CertificateID string `json:"certificate_id"`
	EmployeeID    string `json:"employee_id"`
	SerialNumber  string `json:"serial_number"`
	Fingerprint   string `json:"fingerprint"`
	Status        string `json:"status"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
}

type IssuedCertificateDTO struct {
	CertificateID  string    `json:"certificate_id"`
	EmployeeID     string    `json:"employee_id"`
	SerialNumber   string    `json:"serial_number"`
	Fingerprint    string    `json:"fingerprint"`
	SubjectURI     string    `json:"subject_uri"`
	CertificatePEM string    `json:"certificate_pem"`
	KeyPEM         string    `json:"key_pem"`
	RootCAPEM      string    `json:"root_ca_pem"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (s *Service) RegisterEmployee(ctx context.Context, cmd RegisterEmployeeCommand) (EmployeeDTO, error) {
	employee, err := domain.NewEmployee(cmd.EmployeeID, cmd.FullName, cmd.Email)
	if err != nil {
		return EmployeeDTO{}, err
	}

	if err := s.employees.Save(ctx, employee); err != nil {
		return EmployeeDTO{}, err
	}

	return toEmployeeDTO(employee), nil
}

func (s *Service) ListEmployees(ctx context.Context, query ListEmployeesQuery) ([]EmployeeDTO, error) {
	employees, err := s.employees.List(ctx, domain.EmployeeFilter{
		Query:  query.Query,
		Status: query.Status,
	})
	if err != nil {
		return nil, err
	}

	result := make([]EmployeeDTO, 0, len(employees))
	for _, employee := range employees {
		result = append(result, toEmployeeDTO(employee))
	}
	return result, nil
}

func (s *Service) SuspendEmployee(ctx context.Context, employeeID string) error {
	employee, err := s.employees.FindByID(ctx, employeeID)
	if err != nil {
		return err
	}

	employee.Suspend()
	return s.employees.Save(ctx, employee)
}

func (s *Service) ListCertificates(ctx context.Context, query ListCertificatesQuery) ([]CertificateRecordDTO, error) {
	records, err := s.certificates.List(ctx, domain.CertificateFilter{
		EmployeeID: query.EmployeeID,
		Status:     query.Status,
	})
	if err != nil {
		return nil, err
	}

	result := make([]CertificateRecordDTO, 0, len(records))
	for _, record := range records {
		result = append(result, toCertificateRecordDTO(record))
	}
	return result, nil
}

func (s *Service) IssueEmployeeCertificate(ctx context.Context, cmd IssueEmployeeCertificateCommand) (IssuedCertificateDTO, error) {
	employee, err := s.employees.FindByID(ctx, cmd.EmployeeID)
	if err != nil {
		return IssuedCertificateDTO{}, err
	}

	if err := employee.ValidateEligibleForCertificate(); err != nil {
		return IssuedCertificateDTO{}, err
	}

	bundle, err := s.authority.IssueEmployeeCertificate(pki.EmployeeCertificateRequest{
		EmployeeID: employee.ID(),
		FullName:   employee.FullName(),
		Email:      employee.Email(),
	})
	if err != nil {
		return IssuedCertificateDTO{}, err
	}

	record, err := domain.NewCertificateRecord(
		kernel.NewID("cert"),
		employee.ID(),
		bundle.SerialNumber,
		bundle.Fingerprint,
		s.clock.Now(),
		bundle.NotAfter,
	)
	if err != nil {
		return IssuedCertificateDTO{}, err
	}

	if err := s.certificates.Save(ctx, record); err != nil {
		return IssuedCertificateDTO{}, err
	}

	return IssuedCertificateDTO{
		CertificateID:  record.ID(),
		EmployeeID:     employee.ID(),
		SerialNumber:   bundle.SerialNumber,
		Fingerprint:    bundle.Fingerprint,
		SubjectURI:     bundle.SubjectURI,
		CertificatePEM: string(bundle.CertificatePEM),
		KeyPEM:         string(bundle.PrivateKeyPEM),
		RootCAPEM:      string(bundle.RootCAPEM),
		ExpiresAt:      bundle.NotAfter,
	}, nil
}

func (s *Service) RevokeCertificate(ctx context.Context, cmd RevokeCertificateCommand) (CertificateRecordDTO, error) {
	record, err := s.certificates.FindByFingerprint(ctx, cmd.Fingerprint)
	if err != nil {
		return CertificateRecordDTO{}, err
	}

	if err := record.Revoke(s.clock.Now()); err != nil {
		return CertificateRecordDTO{}, err
	}

	if err := s.certificates.Save(ctx, record); err != nil {
		return CertificateRecordDTO{}, err
	}

	return toCertificateRecordDTO(record), nil
}

func toEmployeeDTO(employee *domain.Employee) EmployeeDTO {
	return EmployeeDTO{
		EmployeeID: employee.ID(),
		FullName:   employee.FullName(),
		Email:      employee.Email(),
		Status:     string(employee.Status()),
	}
}

func toCertificateRecordDTO(record *domain.CertificateRecord) CertificateRecordDTO {
	return CertificateRecordDTO{
		CertificateID: record.ID(),
		EmployeeID:    record.EmployeeID(),
		SerialNumber:  record.SerialNumber(),
		Fingerprint:   record.Fingerprint(),
		Status:        string(record.Status()),
		IssuedAt:      record.IssuedAt().Format(time.RFC3339),
		ExpiresAt:     record.ExpiresAt().Format(time.RFC3339),
	}
}

func IsNotFound(err error) bool {
	return errors.Is(err, kernel.ErrNotFound)
}
