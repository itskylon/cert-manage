package application

import (
	"context"
	"errors"
	"time"

	accessdomain "certificate-platform/internal/access/domain"
	enrollmentdomain "certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/shared/kernel"
)

type Service struct {
	employees    enrollmentdomain.EmployeeRepository
	certificates enrollmentdomain.CertificateRepository
	policy       accessdomain.CertificateAccessPolicy
}

func NewService(
	employees enrollmentdomain.EmployeeRepository,
	certificates enrollmentdomain.CertificateRepository,
) *Service {
	return &Service{
		employees:    employees,
		certificates: certificates,
		policy:       accessdomain.CertificateAccessPolicy{},
	}
}

type AuthorizeCertificateCommand struct {
	Fingerprint string
}

type RevokeCertificateCommand struct {
	Fingerprint string
}

type AuthorizationResult struct {
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	EmployeeID string `json:"employee_id,omitempty"`
	FullName   string `json:"full_name,omitempty"`
}

type CertificateState struct {
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
}

func (s *Service) Authorize(ctx context.Context, cmd AuthorizeCertificateCommand) (AuthorizationResult, error) {
	record, err := s.certificates.FindByFingerprint(ctx, cmd.Fingerprint)
	if err != nil {
		if errors.Is(err, kernel.ErrNotFound) {
			return AuthorizationResult{Allowed: false, Reason: accessdomain.ReasonUnknownCertificate}, nil
		}
		return AuthorizationResult{}, err
	}

	employee, err := s.employees.FindByID(ctx, record.EmployeeID())
	if err != nil {
		if errors.Is(err, kernel.ErrNotFound) {
			return AuthorizationResult{Allowed: false, Reason: accessdomain.ReasonEmployeeUnavailable}, nil
		}
		return AuthorizationResult{}, err
	}

	decision := s.policy.Evaluate(accessdomain.AccessInput{
		CertificateKnown:   true,
		CertificateRevoked: record.IsRevoked(),
		EmployeeActive:     employee.CanReceiveCertificate(),
	})

	result := AuthorizationResult{
		Allowed: decision.Allowed,
		Reason:  decision.Reason,
	}
	if decision.Allowed {
		result.EmployeeID = employee.ID()
		result.FullName = employee.FullName()
	}

	return result, nil
}

func (s *Service) RevokeCertificate(ctx context.Context, cmd RevokeCertificateCommand) (CertificateState, error) {
	record, err := s.certificates.FindByFingerprint(ctx, cmd.Fingerprint)
	if err != nil {
		return CertificateState{}, err
	}

	if err := record.Revoke(time.Now().UTC()); err != nil {
		return CertificateState{}, err
	}

	if err := s.certificates.Save(ctx, record); err != nil {
		return CertificateState{}, err
	}

	return CertificateState{
		Fingerprint: record.Fingerprint(),
		Status:      string(record.Status()),
	}, nil
}
