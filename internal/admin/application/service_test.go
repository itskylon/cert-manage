package application_test

import (
	"context"
	"testing"
	"time"

	"certificate-platform/internal/admin/application"
	"certificate-platform/internal/admin/infrastructure/memory"
	enrollmentmemory "certificate-platform/internal/enrollment/infrastructure/memory"
	"certificate-platform/internal/shared/pki"
)

func TestBootstrapDefaultSuperAdminCreatesAccountAndCertificate(t *testing.T) {
	service := newAdminService(t)

	result, err := service.BootstrapDefaultSuperAdmin(context.Background(), application.BootstrapDefaultSuperAdminCommand{
		Username:    "root-admin",
		Password:    "change-me-now",
		DisplayName: "Root Admin",
		Email:       "root@example.com",
		Locale:      "zh-CN",
	})
	if err != nil {
		t.Fatalf("unexpected bootstrap error: %v", err)
	}

	if result.Username != "root-admin" {
		t.Fatalf("expected username root-admin, got %s", result.Username)
	}
	if result.CertificateFingerprint == "" {
		t.Fatal("expected bootstrap admin certificate fingerprint")
	}
	if result.CertificatePEM == "" || result.KeyPEM == "" {
		t.Fatal("expected bootstrap admin certificate material")
	}
}

func TestAdminLoginRequiresKnownCertificateAndCorrectPassword(t *testing.T) {
	service := newAdminService(t)

	bootstrap, err := service.BootstrapDefaultSuperAdmin(context.Background(), application.BootstrapDefaultSuperAdminCommand{
		Username:    "root-admin",
		Password:    "change-me-now",
		DisplayName: "Root Admin",
		Email:       "root@example.com",
		Locale:      "en-US",
	})
	if err != nil {
		t.Fatalf("unexpected bootstrap error: %v", err)
	}

	session, err := service.Login(context.Background(), application.LoginCommand{
		Username:               "root-admin",
		Password:               "change-me-now",
		CertificateFingerprint: bootstrap.CertificateFingerprint,
		Locale:                 "en-US",
	})
	if err != nil {
		t.Fatalf("unexpected login error: %v", err)
	}

	if session.Username != "root-admin" {
		t.Fatalf("expected session username root-admin, got %s", session.Username)
	}
	if len(session.Permissions) == 0 {
		t.Fatal("expected permissions in session")
	}

	if _, err := service.Login(context.Background(), application.LoginCommand{
		Username:               "root-admin",
		Password:               "bad-password",
		CertificateFingerprint: bootstrap.CertificateFingerprint,
		Locale:                 "en-US",
	}); err == nil {
		t.Fatal("expected login to fail for bad password")
	}

	if _, err := service.Login(context.Background(), application.LoginCommand{
		Username:               "root-admin",
		Password:               "change-me-now",
		CertificateFingerprint: "unknown-cert",
		Locale:                 "en-US",
	}); err == nil {
		t.Fatal("expected login to fail for unknown certificate")
	}
}

func TestDownloadBundleUsesLocalizedFileNames(t *testing.T) {
	service := newAdminService(t)

	bootstrap, err := service.BootstrapDefaultSuperAdmin(context.Background(), application.BootstrapDefaultSuperAdminCommand{
		Username:    "root-admin",
		Password:    "change-me-now",
		DisplayName: "Root Admin",
		Email:       "root@example.com",
		Locale:      "zh-CN",
	})
	if err != nil {
		t.Fatalf("unexpected bootstrap error: %v", err)
	}

	zhBundle, err := service.BuildAdminCertificateDownload(context.Background(), application.BuildCertificateDownloadCommand{
		CertificateID: bootstrap.CertificateID,
		Locale:        "zh-CN",
	})
	if err != nil {
		t.Fatalf("unexpected zh bundle error: %v", err)
	}
	if zhBundle.FileName != "管理员证书-root-admin.zip" {
		t.Fatalf("expected zh filename, got %s", zhBundle.FileName)
	}

	enBundle, err := service.BuildAdminCertificateDownload(context.Background(), application.BuildCertificateDownloadCommand{
		CertificateID: bootstrap.CertificateID,
		Locale:        "en-US",
	})
	if err != nil {
		t.Fatalf("unexpected en bundle error: %v", err)
	}
	if enBundle.FileName != "admin-certificate-root-admin.zip" {
		t.Fatalf("expected en filename, got %s", enBundle.FileName)
	}
	if len(enBundle.ZipBytes) == 0 {
		t.Fatal("expected downloadable zip bytes")
	}
}

func newAdminService(t *testing.T) *application.Service {
	t.Helper()

	authority, err := pki.NewLocalAuthority("Company Root CA")
	if err != nil {
		t.Fatalf("unexpected authority error: %v", err)
	}

	return application.NewService(
		memory.NewAdminAccountRepository(),
		memory.NewRoleRepository(),
		memory.NewAdminCertificateRepository(),
		memory.NewAuditRepository(),
		enrollmentmemory.NewEmployeeRepository(),
		enrollmentmemory.NewCertificateRepository(),
		authority,
		fakeClock{now: time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)},
	)
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}
