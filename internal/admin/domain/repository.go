package domain

import "context"

type AdminAccountRepository interface {
	Save(context.Context, *AdminAccount) error
	FindByUsername(context.Context, string) (*AdminAccount, error)
	List(context.Context) ([]*AdminAccount, error)
}

type RoleRepository interface {
	Save(context.Context, *Role) error
	FindByID(context.Context, string) (*Role, error)
	List(context.Context) ([]*Role, error)
}

type AdminCertificateFilter struct {
	Username string
	Status   string
}

type AdminCertificateRepository interface {
	Save(context.Context, *AdminCertificate) error
	FindByID(context.Context, string) (*AdminCertificate, error)
	FindByFingerprint(context.Context, string) (*AdminCertificate, error)
	List(context.Context, AdminCertificateFilter) ([]*AdminCertificate, error)
}

type AuditFilter struct {
	Actor  string
	Action string
}

type AuditRepository interface {
	Append(context.Context, *AuditEntry) error
	List(context.Context, AuditFilter) ([]*AuditEntry, error)
}
