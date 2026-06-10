package application

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"certificate-platform/internal/admin/domain"
	"certificate-platform/internal/shared/kernel"
	"certificate-platform/internal/shared/pki"
)

var (
	ErrInvalidCredentials   = errors.New("invalid admin credentials")
	ErrAdminDisabled        = errors.New("admin account disabled")
	ErrPermissionDenied     = errors.New("permission denied")
	ErrClientCertificateGap = errors.New("client certificate required")
)

var superAdminPermissions = []string{
	"dashboard:read",
	"employee:create",
	"employee:read",
	"employee:update",
	"employee:suspend",
	"certificate:issue",
	"certificate:read",
	"certificate:revoke",
	"certificate:download",
	"admin:login",
	"admin:read",
	"admin:create",
	"admin:update",
	"rbac:read",
	"rbac:write",
	"audit:read",
}

type CertificateAuthority interface {
	IssueAdminCertificate(pki.AdminCertificateRequest) (pki.IssuedCertificate, error)
}

type Service struct {
	accounts     domain.AdminAccountRepository
	roles        domain.RoleRepository
	certificates domain.AdminCertificateRepository
	audits       domain.AuditRepository
	authority    CertificateAuthority
	clock        kernel.Clock
}

func NewService(
	accounts domain.AdminAccountRepository,
	roles domain.RoleRepository,
	certificates domain.AdminCertificateRepository,
	audits domain.AuditRepository,
	_ any,
	_ any,
	authority CertificateAuthority,
	clock kernel.Clock,
) *Service {
	return &Service{
		accounts:     accounts,
		roles:        roles,
		certificates: certificates,
		audits:       audits,
		authority:    authority,
		clock:        clock,
	}
}

type BootstrapDefaultSuperAdminCommand struct {
	Username    string
	Password    string
	DisplayName string
	Email       string
	Locale      string
}

type BootstrapDefaultSuperAdminResult struct {
	Username               string `json:"username"`
	CertificateID          string `json:"certificate_id"`
	CertificateFingerprint string `json:"certificate_fingerprint"`
	CertificatePEM         string `json:"certificate_pem"`
	KeyPEM                 string `json:"key_pem"`
	RootCAPEM              string `json:"root_ca_pem"`
}

type LoginCommand struct {
	Username               string
	Password               string
	CertificateFingerprint string
	Locale                 string
}

type SessionDTO struct {
	Username               string   `json:"username"`
	DisplayName            string   `json:"display_name"`
	Email                  string   `json:"email"`
	Locale                 string   `json:"locale"`
	CertificateFingerprint string   `json:"certificate_fingerprint"`
	Permissions            []string `json:"permissions"`
}

type BuildCertificateDownloadCommand struct {
	CertificateID string
	Locale        string
}

type CertificateDownloadDTO struct {
	FileName string
	ZipBytes []byte
}

type RoleDTO struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	System      bool     `json:"system"`
}

type AdminCertificateDTO struct {
	CertificateID string `json:"certificate_id"`
	Username      string `json:"username"`
	SerialNumber  string `json:"serial_number"`
	Fingerprint   string `json:"fingerprint"`
	Status        string `json:"status"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
}

type AuditEntryDTO struct {
	ID           string `json:"id"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Message      string `json:"message"`
	MessageZH    string `json:"message_zh"`
	MessageEN    string `json:"message_en"`
	OccurredAt   string `json:"occurred_at"`
}

type RevokeAdminCertificateCommand struct {
	Fingerprint string
	Actor       string
}

func (s *Service) BootstrapDefaultSuperAdmin(ctx context.Context, cmd BootstrapDefaultSuperAdminCommand) (BootstrapDefaultSuperAdminResult, error) {
	if strings.TrimSpace(cmd.Username) == "" {
		return BootstrapDefaultSuperAdminResult{}, errors.New("bootstrap admin username is required")
	}
	if strings.TrimSpace(cmd.Password) == "" {
		return BootstrapDefaultSuperAdminResult{}, errors.New("bootstrap admin password is required")
	}

	role, err := ensureSuperAdminRole()
	if err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}
	if err := s.roles.Save(ctx, role); err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}

	passwordHash, passwordSalt, err := hashPassword(cmd.Password)
	if err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}

	account, err := s.accounts.FindByUsername(ctx, cmd.Username)
	switch {
	case errors.Is(err, kernel.ErrNotFound):
		account, err = domain.NewAdminAccount(
			cmd.Username,
			passwordHash,
			passwordSalt,
			cmd.DisplayName,
			cmd.Email,
			cmd.Locale,
			[]string{role.ID()},
		)
		if err != nil {
			return BootstrapDefaultSuperAdminResult{}, err
		}
	case err != nil:
		return BootstrapDefaultSuperAdminResult{}, err
	default:
		if err := account.UpdateProfile(passwordHash, passwordSalt, cmd.DisplayName, cmd.Email, cmd.Locale, []string{role.ID()}); err != nil {
			return BootstrapDefaultSuperAdminResult{}, err
		}
		account.Enable()
	}

	if err := s.accounts.Save(ctx, account); err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}

	activeCert, err := s.findLatestActiveCertificate(ctx, cmd.Username)
	switch {
	case err == nil:
	case errors.Is(err, kernel.ErrNotFound):
		activeCert, err = s.issueAdminCertificate(ctx, account)
		if err != nil {
			return BootstrapDefaultSuperAdminResult{}, err
		}
	default:
		return BootstrapDefaultSuperAdminResult{}, err
	}

	account.MarkCertificate(activeCert.ID(), activeCert.Fingerprint())
	if err := s.accounts.Save(ctx, account); err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}

	if err := s.appendAudit(ctx, account.Username(), "admin.bootstrap", "admin", account.Username(),
		fmt.Sprintf("初始化超级管理员 %s", account.Username()),
		fmt.Sprintf("Bootstrapped super admin %s", account.Username()),
	); err != nil {
		return BootstrapDefaultSuperAdminResult{}, err
	}

	return BootstrapDefaultSuperAdminResult{
		Username:               account.Username(),
		CertificateID:          activeCert.ID(),
		CertificateFingerprint: activeCert.Fingerprint(),
		CertificatePEM:         activeCert.CertificatePEM(),
		KeyPEM:                 activeCert.KeyPEM(),
		RootCAPEM:              activeCert.RootCAPEM(),
	}, nil
}

func (s *Service) Login(ctx context.Context, cmd LoginCommand) (SessionDTO, error) {
	if strings.TrimSpace(cmd.CertificateFingerprint) == "" {
		return SessionDTO{}, ErrClientCertificateGap
	}

	account, err := s.accounts.FindByUsername(ctx, cmd.Username)
	if err != nil {
		if errors.Is(err, kernel.ErrNotFound) {
			return SessionDTO{}, ErrInvalidCredentials
		}
		return SessionDTO{}, err
	}
	if account.Status() != domain.AccountStatusActive {
		return SessionDTO{}, ErrAdminDisabled
	}
	if !verifyPassword(cmd.Password, account.PasswordSalt(), account.PasswordHash()) {
		return SessionDTO{}, ErrInvalidCredentials
	}

	cert, err := s.certificates.FindByFingerprint(ctx, cmd.CertificateFingerprint)
	if err != nil {
		if errors.Is(err, kernel.ErrNotFound) {
			return SessionDTO{}, ErrInvalidCredentials
		}
		return SessionDTO{}, err
	}
	if cert.Username() != account.Username() || cert.IsRevoked() {
		return SessionDTO{}, ErrInvalidCredentials
	}

	permissions, err := s.permissionsForRoleIDs(ctx, account.RoleIDs())
	if err != nil {
		return SessionDTO{}, err
	}

	session := SessionDTO{
		Username:               account.Username(),
		DisplayName:            account.DisplayName(),
		Email:                  account.Email(),
		Locale:                 chooseLocale(cmd.Locale, account.Locale()),
		CertificateFingerprint: cert.Fingerprint(),
		Permissions:            permissions,
	}
	if err := s.appendAudit(ctx, account.Username(), "admin.login", "admin", account.Username(),
		fmt.Sprintf("管理员 %s 通过双因子登录后台", account.Username()),
		fmt.Sprintf("Admin %s logged into the backoffice with two factors", account.Username()),
	); err != nil {
		return SessionDTO{}, err
	}
	return session, nil
}

func (s *Service) BuildAdminCertificateDownload(ctx context.Context, cmd BuildCertificateDownloadCommand) (CertificateDownloadDTO, error) {
	cert, err := s.certificates.FindByID(ctx, cmd.CertificateID)
	if err != nil {
		return CertificateDownloadDTO{}, err
	}
	return buildCertificateDownload(cert, cmd.Locale)
}

func (s *Service) BuildLatestAdminCertificateDownload(ctx context.Context, username, locale string) (CertificateDownloadDTO, error) {
	cert, err := s.findLatestActiveCertificate(ctx, username)
	if err != nil {
		return CertificateDownloadDTO{}, err
	}
	return buildCertificateDownload(cert, locale)
}

func (s *Service) RevokeAdminCertificate(ctx context.Context, cmd RevokeAdminCertificateCommand) (AdminCertificateDTO, error) {
	record, err := s.certificates.FindByFingerprint(ctx, cmd.Fingerprint)
	if err != nil {
		return AdminCertificateDTO{}, err
	}
	if err := record.Revoke(s.clock.Now()); err != nil {
		return AdminCertificateDTO{}, err
	}
	if err := s.certificates.Save(ctx, record); err != nil {
		return AdminCertificateDTO{}, err
	}
	if err := s.appendAudit(ctx, cmd.Actor, "admin.certificate.revoke", "admin_certificate", record.ID(),
		fmt.Sprintf("管理员证书 %s 已被吊销", record.ID()),
		fmt.Sprintf("Admin certificate %s was revoked", record.ID()),
	); err != nil {
		return AdminCertificateDTO{}, err
	}
	return AdminCertificateDTO{
		CertificateID: record.ID(),
		Username:      record.Username(),
		SerialNumber:  record.SerialNumber(),
		Fingerprint:   record.Fingerprint(),
		Status:        string(record.Status()),
		IssuedAt:      record.IssuedAt().Format(time.RFC3339),
		ExpiresAt:     record.ExpiresAt().Format(time.RFC3339),
	}, nil
}

func (s *Service) GetSession(ctx context.Context, username, fingerprint, locale string) (SessionDTO, error) {
	account, err := s.accounts.FindByUsername(ctx, username)
	if err != nil {
		return SessionDTO{}, err
	}
	permissions, err := s.permissionsForRoleIDs(ctx, account.RoleIDs())
	if err != nil {
		return SessionDTO{}, err
	}
	return SessionDTO{
		Username:               account.Username(),
		DisplayName:            account.DisplayName(),
		Email:                  account.Email(),
		Locale:                 chooseLocale(locale, account.Locale()),
		CertificateFingerprint: fingerprint,
		Permissions:            permissions,
	}, nil
}

func (s *Service) ListRoles(ctx context.Context) ([]RoleDTO, error) {
	roles, err := s.roles.List(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]RoleDTO, 0, len(roles))
	for _, role := range roles {
		result = append(result, RoleDTO{
			ID:          role.ID(),
			Name:        role.Name(),
			Permissions: role.Permissions(),
			System:      role.IsSystem(),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func (s *Service) ListAdminCertificates(ctx context.Context, username string) ([]AdminCertificateDTO, error) {
	records, err := s.certificates.List(ctx, domain.AdminCertificateFilter{Username: username})
	if err != nil {
		return nil, err
	}
	result := make([]AdminCertificateDTO, 0, len(records))
	for _, record := range records {
		result = append(result, AdminCertificateDTO{
			CertificateID: record.ID(),
			Username:      record.Username(),
			SerialNumber:  record.SerialNumber(),
			Fingerprint:   record.Fingerprint(),
			Status:        string(record.Status()),
			IssuedAt:      record.IssuedAt().Format(time.RFC3339),
			ExpiresAt:     record.ExpiresAt().Format(time.RFC3339),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].IssuedAt > result[j].IssuedAt })
	return result, nil
}

func (s *Service) ListAuditEntries(ctx context.Context, locale string) ([]AuditEntryDTO, error) {
	entries, err := s.audits.List(ctx, domain.AuditFilter{})
	if err != nil {
		return nil, err
	}
	result := make([]AuditEntryDTO, 0, len(entries))
	for _, entry := range entries {
		result = append(result, AuditEntryDTO{
			ID:           entry.ID(),
			Actor:        entry.Actor(),
			Action:       entry.Action(),
			ResourceType: entry.ResourceType(),
			ResourceID:   entry.ResourceID(),
			Message:      localizedMessage(locale, entry.MessageZH(), entry.MessageEN()),
			MessageZH:    entry.MessageZH(),
			MessageEN:    entry.MessageEN(),
			OccurredAt:   entry.OccurredAt().Format(time.RFC3339),
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].OccurredAt > result[j].OccurredAt })
	return result, nil
}

func (s *Service) appendAudit(ctx context.Context, actor, action, resourceType, resourceID, messageZH, messageEN string) error {
	entry, err := domain.NewAuditEntry(
		kernel.NewID("audit"),
		actor,
		action,
		resourceType,
		resourceID,
		messageZH,
		messageEN,
		s.clock.Now(),
	)
	if err != nil {
		return err
	}
	return s.audits.Append(ctx, entry)
}

func (s *Service) issueAdminCertificate(ctx context.Context, account *domain.AdminAccount) (*domain.AdminCertificate, error) {
	bundle, err := s.authority.IssueAdminCertificate(pki.AdminCertificateRequest{
		Username:    account.Username(),
		DisplayName: account.DisplayName(),
		Email:       account.Email(),
	})
	if err != nil {
		return nil, err
	}

	record, err := domain.NewAdminCertificate(
		kernel.NewID("admcert"),
		account.Username(),
		bundle.SerialNumber,
		bundle.Fingerprint,
		s.clock.Now(),
		bundle.NotAfter,
		string(bundle.CertificatePEM),
		string(bundle.PrivateKeyPEM),
		string(bundle.RootCAPEM),
		bundle.SubjectURI,
	)
	if err != nil {
		return nil, err
	}
	if err := s.certificates.Save(ctx, record); err != nil {
		return nil, err
	}
	return record, nil
}

func (s *Service) findLatestActiveCertificate(ctx context.Context, username string) (*domain.AdminCertificate, error) {
	records, err := s.certificates.List(ctx, domain.AdminCertificateFilter{
		Username: username,
		Status:   string(domain.AdminCertificateStatusActive),
	})
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, kernel.ErrNotFound
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].IssuedAt().After(records[j].IssuedAt())
	})
	return records[0], nil
}

func (s *Service) permissionsForRoleIDs(ctx context.Context, roleIDs []string) ([]string, error) {
	permissions := make(map[string]struct{})
	for _, roleID := range roleIDs {
		role, err := s.roles.FindByID(ctx, roleID)
		if err != nil {
			return nil, err
		}
		for _, permission := range role.Permissions() {
			permissions[permission] = struct{}{}
		}
	}

	result := make([]string, 0, len(permissions))
	for permission := range permissions {
		result = append(result, permission)
	}
	sort.Strings(result)
	return result, nil
}

func ensureSuperAdminRole() (*domain.Role, error) {
	return domain.NewRole("role-super-admin", "Super Admin", superAdminPermissions, true)
}

func buildCertificateDownload(cert *domain.AdminCertificate, locale string) (CertificateDownloadDTO, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	files := map[string]string{
		"admin-cert.pem": cert.CertificatePEM(),
		"admin-key.pem":  cert.KeyPEM(),
		"admin-root.pem": cert.RootCAPEM(),
		"README.txt":     localizedBundleREADME(locale, cert.Username()),
	}
	for name, content := range files {
		writer, err := zw.Create(name)
		if err != nil {
			return CertificateDownloadDTO{}, fmt.Errorf("create zip entry %s: %w", name, err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			return CertificateDownloadDTO{}, fmt.Errorf("write zip entry %s: %w", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return CertificateDownloadDTO{}, fmt.Errorf("close zip: %w", err)
	}

	prefix := "admin-certificate"
	if isChineseLocale(locale) {
		prefix = "管理员证书"
	}
	return CertificateDownloadDTO{
		FileName: fmt.Sprintf("%s-%s.zip", prefix, cert.Username()),
		ZipBytes: buf.Bytes(),
	}, nil
}

func localizedBundleREADME(locale, username string) string {
	if isChineseLocale(locale) {
		return fmt.Sprintf("管理员 %s 证书包\n\nadmin-cert.pem: 管理员客户端证书\nadmin-key.pem: 管理员私钥\nadmin-root.pem: 管理后台根证书\n", username)
	}
	return fmt.Sprintf("Admin certificate bundle for %s\n\nadmin-cert.pem: admin client certificate\nadmin-key.pem: admin private key\nadmin-root.pem: admin backoffice root CA\n", username)
}

func localizedMessage(locale, zh, en string) string {
	if isChineseLocale(locale) {
		return zh
	}
	return en
}

func chooseLocale(preferred, fallback string) string {
	if strings.TrimSpace(preferred) == "" {
		return normalizeLocale(fallback)
	}
	return normalizeLocale(preferred)
}

func normalizeLocale(locale string) string {
	if isChineseLocale(locale) {
		return "zh-CN"
	}
	return "en-US"
}

func isChineseLocale(locale string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(locale)), "zh")
}

func hashPassword(password string) (string, string, error) {
	if strings.TrimSpace(password) == "" {
		return "", "", errors.New("admin password is required")
	}
	var saltBytes [16]byte
	if _, err := rand.Read(saltBytes[:]); err != nil {
		return "", "", fmt.Errorf("generate password salt: %w", err)
	}
	salt := hex.EncodeToString(saltBytes[:])
	sum := sha256.Sum256([]byte(salt + ":" + password))
	return hex.EncodeToString(sum[:]), salt, nil
}

func verifyPassword(password, salt, expected string) bool {
	sum := sha256.Sum256([]byte(salt + ":" + password))
	actual := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}
