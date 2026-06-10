package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"certificate-platform/internal/enrollment/application"
	enrollmentdomain "certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/kernel"
	"certificate-platform/internal/shared/pki"
)

func TestEnrollmentServiceRegistersAndIssuesCertificates(t *testing.T) {
	service := newEnrollmentService(t)
	ctx := context.Background()

	employee, err := service.RegisterEmployee(ctx, application.RegisterEmployeeCommand{
		EmployeeID: "emp-001",
		FullName:   "Alice Doe",
		Email:      "alice@example.com",
	})
	if err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}

	if employee.EmployeeID != "emp-001" {
		t.Fatalf("expected employee ID emp-001, got %s", employee.EmployeeID)
	}

	bundle, err := service.IssueEmployeeCertificate(ctx, application.IssueEmployeeCertificateCommand{
		EmployeeID: "emp-001",
	})
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	if bundle.Fingerprint == "" || len(bundle.CertificatePEM) == 0 || len(bundle.KeyPEM) == 0 {
		t.Fatalf("expected non-empty certificate bundle, got %+v", bundle)
	}
}

func TestEnrollmentServiceRejectsIssuanceForInactiveEmployees(t *testing.T) {
	service := newEnrollmentService(t)
	ctx := context.Background()

	if _, err := service.RegisterEmployee(ctx, application.RegisterEmployeeCommand{
		EmployeeID: "emp-002",
		FullName:   "Bob Doe",
		Email:      "bob@example.com",
	}); err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}

	if err := service.SuspendEmployee(ctx, "emp-002"); err != nil {
		t.Fatalf("unexpected suspend error: %v", err)
	}

	if _, err := service.IssueEmployeeCertificate(ctx, application.IssueEmployeeCertificateCommand{
		EmployeeID: "emp-002",
	}); !errors.Is(err, enrollmentdomain.ErrEmployeeNotEligible) {
		t.Fatalf("expected ErrEmployeeNotEligible, got %v", err)
	}
}

func TestEnrollmentServiceRevokesIssuedCertificates(t *testing.T) {
	service := newEnrollmentService(t)
	ctx := context.Background()

	if _, err := service.RegisterEmployee(ctx, application.RegisterEmployeeCommand{
		EmployeeID: "emp-003",
		FullName:   "Carol Doe",
		Email:      "carol@example.com",
	}); err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}

	bundle, err := service.IssueEmployeeCertificate(ctx, application.IssueEmployeeCertificateCommand{
		EmployeeID: "emp-003",
	})
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	record, err := service.RevokeCertificate(ctx, application.RevokeCertificateCommand{
		Fingerprint: bundle.Fingerprint,
	})
	if err != nil {
		t.Fatalf("unexpected revoke error: %v", err)
	}

	if record.Status != string(enrollmentdomain.CertificateStatusRevoked) {
		t.Fatalf("expected revoked status, got %s", record.Status)
	}
}

func newEnrollmentService(t *testing.T) *application.Service {
	t.Helper()

	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	return application.NewService(
		memory.NewEmployeeRepository(),
		memory.NewCertificateRepository(),
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)},
	)
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}

var _ kernel.Clock = fakeClock{}
