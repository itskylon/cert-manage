package application_test

import (
	"context"
	"testing"
	"time"

	accessapplication "certificate-platform/internal/access/application"
	enrollmentapplication "certificate-platform/internal/enrollment/application"
	"certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/pki"
)

func TestAuthorizeReturnsEmployeeIdentityWhenCertificateIsAllowed(t *testing.T) {
	accessService, issued := newAccessFixture(t, func(service *enrollmentapplication.Service) {})

	result, err := accessService.Authorize(context.Background(), accessapplication.AuthorizeCertificateCommand{
		Fingerprint: issued.Fingerprint,
	})
	if err != nil {
		t.Fatalf("unexpected authorize error: %v", err)
	}

	if !result.Allowed || result.EmployeeID != "emp-100" {
		t.Fatalf("expected allowed result for emp-100, got %+v", result)
	}
}

func TestAuthorizeReturnsStructuredDenialForUnknownOrRevokedCertificates(t *testing.T) {
	accessService, issued := newAccessFixture(t, func(service *enrollmentapplication.Service) {})

	unknown, err := accessService.Authorize(context.Background(), accessapplication.AuthorizeCertificateCommand{
		Fingerprint: "unknown",
	})
	if err != nil {
		t.Fatalf("unexpected authorize error: %v", err)
	}
	if unknown.Allowed || unknown.Reason != "unknown_certificate" {
		t.Fatalf("expected unknown denial, got %+v", unknown)
	}

	if _, err := accessService.RevokeCertificate(context.Background(), accessapplication.RevokeCertificateCommand{
		Fingerprint: issued.Fingerprint,
	}); err != nil {
		t.Fatalf("unexpected revoke error: %v", err)
	}

	revoked, err := accessService.Authorize(context.Background(), accessapplication.AuthorizeCertificateCommand{
		Fingerprint: issued.Fingerprint,
	})
	if err != nil {
		t.Fatalf("unexpected authorize error: %v", err)
	}
	if revoked.Allowed || revoked.Reason != "revoked_certificate" {
		t.Fatalf("expected revoked denial, got %+v", revoked)
	}
}

func TestAuthorizeDeniesInactiveEmployees(t *testing.T) {
	accessService, issued := newAccessFixture(t, func(service *enrollmentapplication.Service) {
		if err := service.SuspendEmployee(context.Background(), "emp-100"); err != nil {
			t.Fatalf("unexpected suspend error: %v", err)
		}
	})

	result, err := accessService.Authorize(context.Background(), accessapplication.AuthorizeCertificateCommand{
		Fingerprint: issued.Fingerprint,
	})
	if err != nil {
		t.Fatalf("unexpected authorize error: %v", err)
	}
	if result.Allowed || result.Reason != "inactive_employee" {
		t.Fatalf("expected inactive employee denial, got %+v", result)
	}
}

func newAccessFixture(t *testing.T, mutate func(*enrollmentapplication.Service)) (*accessapplication.Service, enrollmentapplication.IssuedCertificateDTO) {
	t.Helper()

	employeeRepo := memory.NewEmployeeRepository()
	certificateRepo := memory.NewCertificateRepository()
	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	enrollmentService := enrollmentapplication.NewService(
		employeeRepo,
		certificateRepo,
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)},
	)

	if _, err := enrollmentService.RegisterEmployee(context.Background(), enrollmentapplication.RegisterEmployeeCommand{
		EmployeeID: "emp-100",
		FullName:   "Demo User",
		Email:      "demo@example.com",
	}); err != nil {
		t.Fatalf("unexpected register error: %v", err)
	}

	issued, err := enrollmentService.IssueEmployeeCertificate(context.Background(), enrollmentapplication.IssueEmployeeCertificateCommand{
		EmployeeID: "emp-100",
	})
	if err != nil {
		t.Fatalf("unexpected issue error: %v", err)
	}

	mutate(enrollmentService)

	return accessapplication.NewService(employeeRepo, certificateRepo), issued
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}
