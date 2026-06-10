package domain_test

import (
	"testing"

	"certificate-platform/internal/enrollment/domain"
)

func TestNewEmployeeStartsActiveAndEligible(t *testing.T) {
	employee, err := domain.NewEmployee("emp-001", "Alice Doe", "alice@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if employee.Status() != domain.EmployeeStatusActive {
		t.Fatalf("expected status %q, got %q", domain.EmployeeStatusActive, employee.Status())
	}

	if !employee.CanReceiveCertificate() {
		t.Fatal("expected active employee to be eligible for certificate issuance")
	}
}

func TestSuspendedAndTerminatedEmployeesCannotReceiveCertificates(t *testing.T) {
	suspended, err := domain.NewEmployee("emp-002", "Bob Doe", "bob@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	suspended.Suspend()

	if suspended.CanReceiveCertificate() {
		t.Fatal("expected suspended employee to be ineligible")
	}

	terminated, err := domain.NewEmployee("emp-003", "Carol Doe", "carol@example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	terminated.Terminate()

	if terminated.CanReceiveCertificate() {
		t.Fatal("expected terminated employee to be ineligible")
	}
}
