package demo

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	accessapplication "certificate-platform/internal/access/application"
	accesshttp "certificate-platform/internal/access/infrastructure/httpapi"
	adminapplication "certificate-platform/internal/admin/application"
	adminhttp "certificate-platform/internal/admin/infrastructure/httpapi"
	adminmysql "certificate-platform/internal/admin/infrastructure/mysql"
	enrollmentapplication "certificate-platform/internal/enrollment/application"
	enrollmenthttp "certificate-platform/internal/enrollment/infrastructure/httpapi"
	mysqlrepo "certificate-platform/internal/enrollment/infrastructure/mysql"
	"certificate-platform/internal/shared/kernel"
	"certificate-platform/internal/shared/pki"
)

type System struct {
	enrollmentHandler http.Handler
	protectedHandler  http.Handler
	protectedTLS      *tls.Config
	adminHandler      http.Handler
	adminTLS          *tls.Config
	rootCertPath      string
	adminRootCertPath string
	db                *sql.DB
}

func NewSystem(cfg Config) (*System, error) {
	if err := os.MkdirAll(cfg.RuntimeDir, 0o755); err != nil {
		return nil, fmt.Errorf("create runtime dir: %w", err)
	}

	db, err := sql.Open("mysql", cfg.MySQLDSN)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	db.SetConnMaxLifetime(3 * time.Minute)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(10)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}
	if err := mysqlrepo.Bootstrap(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	employeeAuthority, err := pki.NewLocalAuthority("Company Employee Root CA")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create employee authority: %w", err)
	}

	adminAuthority, err := pki.NewLocalAuthority("Company Admin Root CA")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create admin authority: %w", err)
	}

	protectedServerBundle, err := employeeAuthority.IssueServerCertificate("localhost")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("issue protected server certificate: %w", err)
	}

	adminServerBundle, err := adminAuthority.IssueServerCertificate("localhost")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("issue admin server certificate: %w", err)
	}

	protectedServerCert, err := tls.X509KeyPair(protectedServerBundle.CertificatePEM, protectedServerBundle.PrivateKeyPEM)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("load protected server key pair: %w", err)
	}

	adminServerCert, err := tls.X509KeyPair(adminServerBundle.CertificatePEM, adminServerBundle.PrivateKeyPEM)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("load admin server key pair: %w", err)
	}

	rootPath := filepath.Join(cfg.RuntimeDir, "root-ca.pem")
	serverCertPath := filepath.Join(cfg.RuntimeDir, "server-cert.pem")
	serverKeyPath := filepath.Join(cfg.RuntimeDir, "server-key.pem")
	adminRootPath := filepath.Join(cfg.RuntimeDir, "admin-root-ca.pem")
	adminServerCertPath := filepath.Join(cfg.RuntimeDir, "admin-server-cert.pem")
	adminServerKeyPath := filepath.Join(cfg.RuntimeDir, "admin-server-key.pem")
	if err := os.WriteFile(rootPath, employeeAuthority.RootCertPEM(), 0o644); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write employee root ca: %w", err)
	}
	if err := os.WriteFile(serverCertPath, protectedServerBundle.CertificatePEM, 0o644); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write protected server cert: %w", err)
	}
	if err := os.WriteFile(serverKeyPath, protectedServerBundle.PrivateKeyPEM, 0o600); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write protected server key: %w", err)
	}
	if err := os.WriteFile(adminRootPath, adminAuthority.RootCertPEM(), 0o644); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write admin root ca: %w", err)
	}
	if err := os.WriteFile(adminServerCertPath, adminServerBundle.CertificatePEM, 0o644); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write admin server cert: %w", err)
	}
	if err := os.WriteFile(adminServerKeyPath, adminServerBundle.PrivateKeyPEM, 0o600); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("write admin server key: %w", err)
	}

	employeeRepo := mysqlrepo.NewEmployeeRepository(db)
	certificateRepo := mysqlrepo.NewCertificateRepository(db)
	adminAccountRepo := adminmysql.NewAdminAccountRepository(db)
	adminRoleRepo := adminmysql.NewRoleRepository(db)
	adminCertificateRepo := adminmysql.NewAdminCertificateRepository(db)
	adminAuditRepo := adminmysql.NewAuditRepository(db)

	enrollmentService := enrollmentapplication.NewService(
		employeeRepo,
		certificateRepo,
		employeeAuthority,
		kernel.SystemClock{},
	)
	accessService := accessapplication.NewService(employeeRepo, certificateRepo)
	adminService := adminapplication.NewService(
		adminAccountRepo,
		adminRoleRepo,
		adminCertificateRepo,
		adminAuditRepo,
		employeeRepo,
		certificateRepo,
		adminAuthority,
		kernel.SystemClock{},
	)

	if cfg.BootstrapAdmin.Username != "" && cfg.BootstrapAdmin.Password != "" {
		bootstrap := cfg.BootstrapAdmin
		if bootstrap.DisplayName == "" {
			bootstrap.DisplayName = "Root Admin"
		}
		if bootstrap.Email == "" {
			bootstrap.Email = bootstrap.Username + "@company.local"
		}
		if bootstrap.Locale == "" {
			bootstrap.Locale = "zh-CN"
		}
		result, err := adminService.BootstrapDefaultSuperAdmin(ctx, adminapplication.BootstrapDefaultSuperAdminCommand{
			Username:    bootstrap.Username,
			Password:    bootstrap.Password,
			DisplayName: bootstrap.DisplayName,
			Email:       bootstrap.Email,
			Locale:      bootstrap.Locale,
		})
		if err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("bootstrap default super admin: %w", err)
		}
		_ = os.WriteFile(filepath.Join(cfg.RuntimeDir, "bootstrap-admin-cert.pem"), []byte(result.CertificatePEM), 0o644)
		_ = os.WriteFile(filepath.Join(cfg.RuntimeDir, "bootstrap-admin-key.pem"), []byte(result.KeyPEM), 0o600)
	}

	return &System{
		enrollmentHandler: enrollmenthttp.NewHandler(enrollmentService, employeeAuthority.RootCertPEM()),
		protectedHandler:  accesshttp.NewProtectedHandler(accessService),
		protectedTLS:      accesshttp.NewMutualTLSServerConfig(protectedServerCert, employeeAuthority.RootPool()),
		adminHandler:      adminhttp.NewHandler(adminService, cfg.AdminSessionSecret, adminhttp.WithEnrollmentService(enrollmentService)),
		adminTLS:          accesshttp.NewMutualTLSServerConfig(adminServerCert, adminAuthority.RootPool()),
		rootCertPath:      rootPath,
		adminRootCertPath: adminRootPath,
		db:                db,
	}, nil
}

func (s *System) EnrollmentHandler() http.Handler {
	return s.enrollmentHandler
}

func (s *System) ProtectedHandler() http.Handler {
	return s.protectedHandler
}

func (s *System) ProtectedTLSConfig() *tls.Config {
	return s.protectedTLS
}

func (s *System) AdminHandler() http.Handler {
	return s.adminHandler
}

func (s *System) AdminTLSConfig() *tls.Config {
	return s.adminTLS
}

func (s *System) RootCertPath() string {
	return s.rootCertPath
}

func (s *System) AdminRootCertPath() string {
	return s.adminRootCertPath
}

func (s *System) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}
