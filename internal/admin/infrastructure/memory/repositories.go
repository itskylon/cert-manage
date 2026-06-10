package memory

import (
	"context"
	"sort"
	"sync"

	"certificate-platform/internal/admin/domain"
	"certificate-platform/internal/shared/kernel"
)

type AdminAccountRepository struct {
	mu         sync.RWMutex
	byUsername map[string]*domain.AdminAccount
}

func NewAdminAccountRepository() *AdminAccountRepository {
	return &AdminAccountRepository{
		byUsername: make(map[string]*domain.AdminAccount),
	}
}

func (r *AdminAccountRepository) Save(_ context.Context, account *domain.AdminAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.byUsername[account.Username()] = account.Clone()
	return nil
}

func (r *AdminAccountRepository) FindByUsername(_ context.Context, username string) (*domain.AdminAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	account, ok := r.byUsername[username]
	if !ok {
		return nil, kernel.ErrNotFound
	}
	return account.Clone(), nil
}

func (r *AdminAccountRepository) List(_ context.Context) ([]*domain.AdminAccount, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*domain.AdminAccount, 0, len(r.byUsername))
	for _, account := range r.byUsername {
		result = append(result, account.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Username() < result[j].Username() })
	return result, nil
}

type RoleRepository struct {
	mu   sync.RWMutex
	byID map[string]*domain.Role
}

func NewRoleRepository() *RoleRepository {
	return &RoleRepository{
		byID: make(map[string]*domain.Role),
	}
}

func (r *RoleRepository) Save(_ context.Context, role *domain.Role) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.byID[role.ID()] = role.Clone()
	return nil
}

func (r *RoleRepository) FindByID(_ context.Context, id string) (*domain.Role, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	role, ok := r.byID[id]
	if !ok {
		return nil, kernel.ErrNotFound
	}
	return role.Clone(), nil
}

func (r *RoleRepository) List(_ context.Context) ([]*domain.Role, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*domain.Role, 0, len(r.byID))
	for _, role := range r.byID {
		result = append(result, role.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID() < result[j].ID() })
	return result, nil
}

type AdminCertificateRepository struct {
	mu            sync.RWMutex
	byID          map[string]*domain.AdminCertificate
	byFingerprint map[string]*domain.AdminCertificate
}

func NewAdminCertificateRepository() *AdminCertificateRepository {
	return &AdminCertificateRepository{
		byID:          make(map[string]*domain.AdminCertificate),
		byFingerprint: make(map[string]*domain.AdminCertificate),
	}
}

func (r *AdminCertificateRepository) Save(_ context.Context, certificate *domain.AdminCertificate) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	clone := certificate.Clone()
	r.byID[clone.ID()] = clone
	r.byFingerprint[clone.Fingerprint()] = clone
	return nil
}

func (r *AdminCertificateRepository) FindByID(_ context.Context, id string) (*domain.AdminCertificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	record, ok := r.byID[id]
	if !ok {
		return nil, kernel.ErrNotFound
	}
	return record.Clone(), nil
}

func (r *AdminCertificateRepository) FindByFingerprint(_ context.Context, fingerprint string) (*domain.AdminCertificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	record, ok := r.byFingerprint[fingerprint]
	if !ok {
		return nil, kernel.ErrNotFound
	}
	return record.Clone(), nil
}

func (r *AdminCertificateRepository) List(_ context.Context, filter domain.AdminCertificateFilter) ([]*domain.AdminCertificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*domain.AdminCertificate, 0, len(r.byID))
	for _, record := range r.byID {
		if filter.Username != "" && record.Username() != filter.Username {
			continue
		}
		if filter.Status != "" && string(record.Status()) != filter.Status {
			continue
		}
		result = append(result, record.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].IssuedAt().After(result[j].IssuedAt()) })
	return result, nil
}

type AuditRepository struct {
	mu      sync.RWMutex
	entries []*domain.AuditEntry
}

func NewAuditRepository() *AuditRepository {
	return &AuditRepository{
		entries: make([]*domain.AuditEntry, 0),
	}
}

func (r *AuditRepository) Append(_ context.Context, entry *domain.AuditEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.entries = append(r.entries, entry.Clone())
	return nil
}

func (r *AuditRepository) List(_ context.Context, filter domain.AuditFilter) ([]*domain.AuditEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*domain.AuditEntry, 0, len(r.entries))
	for _, entry := range r.entries {
		if filter.Actor != "" && entry.Actor() != filter.Actor {
			continue
		}
		if filter.Action != "" && entry.Action() != filter.Action {
			continue
		}
		result = append(result, entry.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].OccurredAt().After(result[j].OccurredAt()) })
	return result, nil
}
