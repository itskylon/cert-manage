package demo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"certificate-platform/internal/platform/demo"
)

func TestDefaultConfigBuildsMySQLDSNWithParseTime(t *testing.T) {
	t.Setenv("CERT_PLATFORM_MYSQL_DSN", "")
	t.Setenv("CERT_PLATFORM_RUNTIME_DIR", "")
	t.Setenv("CERT_PLATFORM_ENROLLMENT_ADDR", "")
	t.Setenv("CERT_PLATFORM_PROTECTED_ADDR", "")
	t.Setenv("CERT_PLATFORM_ADMIN_ADDR", "")
	t.Setenv("CERT_PLATFORM_ADMIN_SESSION_SECRET", "")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_USERNAME", "")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_PASSWORD", "")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_DISPLAY_NAME", "")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_EMAIL", "")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_LOCALE", "")

	cfg := demo.LoadConfig()

	if cfg.RuntimeDir != "work/runtime" {
		t.Fatalf("expected default runtime dir work/runtime, got %s", cfg.RuntimeDir)
	}
	if cfg.EnrollmentAddr != ":8080" {
		t.Fatalf("expected default enrollment addr :8080, got %s", cfg.EnrollmentAddr)
	}
	if cfg.ProtectedAddr != ":8443" {
		t.Fatalf("expected default protected addr :8443, got %s", cfg.ProtectedAddr)
	}
	if cfg.AdminAddr != ":9443" {
		t.Fatalf("expected default admin addr :9443, got %s", cfg.AdminAddr)
	}
	if cfg.AdminSessionSecret == "" {
		t.Fatal("expected default admin session secret to be populated")
	}
	if !strings.Contains(cfg.MySQLDSN, "parseTime=true") {
		t.Fatalf("expected DSN to enable parseTime, got %s", cfg.MySQLDSN)
	}
	if !strings.Contains(cfg.MySQLDSN, "/certificate_platform") {
		t.Fatalf("expected DSN to target certificate_platform DB, got %s", cfg.MySQLDSN)
	}
}

func TestLoadConfigRespectsCustomListenAddresses(t *testing.T) {
	t.Setenv("CERT_PLATFORM_ENROLLMENT_ADDR", ":18080")
	t.Setenv("CERT_PLATFORM_PROTECTED_ADDR", ":18443")

	cfg := demo.LoadConfig()

	if cfg.EnrollmentAddr != ":18080" {
		t.Fatalf("expected custom enrollment addr :18080, got %s", cfg.EnrollmentAddr)
	}
	if cfg.ProtectedAddr != ":18443" {
		t.Fatalf("expected custom protected addr :18443, got %s", cfg.ProtectedAddr)
	}
}

func TestLoadConfigReadsBootstrapAdminSettings(t *testing.T) {
	t.Setenv("CERT_PLATFORM_ADMIN_ADDR", ":19443")
	t.Setenv("CERT_PLATFORM_ADMIN_SESSION_SECRET", "super-secret")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_USERNAME", "root-admin")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_PASSWORD", "change-me")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_DISPLAY_NAME", "Root Admin")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_EMAIL", "root@example.com")
	t.Setenv("CERT_PLATFORM_BOOTSTRAP_ADMIN_LOCALE", "zh-CN")

	cfg := demo.LoadConfig()

	if cfg.AdminAddr != ":19443" {
		t.Fatalf("expected custom admin addr :19443, got %s", cfg.AdminAddr)
	}
	if cfg.AdminSessionSecret != "super-secret" {
		t.Fatalf("expected custom admin session secret, got %s", cfg.AdminSessionSecret)
	}
	if cfg.BootstrapAdmin.Username != "root-admin" {
		t.Fatalf("expected bootstrap admin username root-admin, got %s", cfg.BootstrapAdmin.Username)
	}
	if cfg.BootstrapAdmin.Password != "change-me" {
		t.Fatalf("expected bootstrap admin password change-me, got %s", cfg.BootstrapAdmin.Password)
	}
	if cfg.BootstrapAdmin.DisplayName != "Root Admin" {
		t.Fatalf("expected bootstrap admin display name Root Admin, got %s", cfg.BootstrapAdmin.DisplayName)
	}
	if cfg.BootstrapAdmin.Email != "root@example.com" {
		t.Fatalf("expected bootstrap admin email root@example.com, got %s", cfg.BootstrapAdmin.Email)
	}
	if cfg.BootstrapAdmin.Locale != "zh-CN" {
		t.Fatalf("expected bootstrap admin locale zh-CN, got %s", cfg.BootstrapAdmin.Locale)
	}
}

func TestLoadConfigReadsDotEnvFile(t *testing.T) {
	tempDir := t.TempDir()
	dotEnvPath := filepath.Join(tempDir, ".env")
	dotEnv := strings.Join([]string{
		"CERT_PLATFORM_RUNTIME_DIR=work/test-runtime",
		"CERT_PLATFORM_ENROLLMENT_ADDR=:38080",
		"CERT_PLATFORM_PROTECTED_ADDR=:38443",
		"CERT_PLATFORM_MYSQL_DSN=cert_user:cert_password@tcp(127.0.0.1:3306)/certificate_platform?parseTime=true",
		"",
	}, "\n")
	if err := os.WriteFile(dotEnvPath, []byte(dotEnv), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	for _, key := range []string{
		"CERT_PLATFORM_RUNTIME_DIR",
		"CERT_PLATFORM_ENROLLMENT_ADDR",
		"CERT_PLATFORM_PROTECTED_ADDR",
		"CERT_PLATFORM_MYSQL_DSN",
	} {
		original, existed := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
		if existed {
			t.Cleanup(func() {
				_ = os.Setenv(key, original)
			})
		} else {
			t.Cleanup(func() {
				_ = os.Unsetenv(key)
			})
		}
	}

	originalWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(originalWD)
	})
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	cfg := demo.LoadConfig()

	if cfg.RuntimeDir != "work/test-runtime" {
		t.Fatalf("expected runtime dir from .env, got %s", cfg.RuntimeDir)
	}
	if cfg.EnrollmentAddr != ":38080" {
		t.Fatalf("expected enrollment addr from .env, got %s", cfg.EnrollmentAddr)
	}
	if cfg.ProtectedAddr != ":38443" {
		t.Fatalf("expected protected addr from .env, got %s", cfg.ProtectedAddr)
	}
	if cfg.MySQLDSN != "cert_user:cert_password@tcp(127.0.0.1:3306)/certificate_platform?parseTime=true" {
		t.Fatalf("expected MySQL DSN from .env, got %s", cfg.MySQLDSN)
	}
}

func TestEnvironmentOverridesDotEnvFile(t *testing.T) {
	tempDir := t.TempDir()
	dotEnvPath := filepath.Join(tempDir, ".env")
	if err := os.WriteFile(dotEnvPath, []byte("CERT_PLATFORM_ENROLLMENT_ADDR=:38080\n"), 0o644); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	originalWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(originalWD)
	})
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	t.Setenv("CERT_PLATFORM_ENROLLMENT_ADDR", ":48080")

	cfg := demo.LoadConfig()

	if cfg.EnrollmentAddr != ":48080" {
		t.Fatalf("expected explicit env var to override .env, got %s", cfg.EnrollmentAddr)
	}
}
