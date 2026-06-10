package memory

import (
	"context"
	"sort"
	"strings"
	"sync"

	"certificate-platform/internal/enrollment/domain"
	"certificate-platform/internal/shared/kernel"
)

type EmployeeRepository struct {
	mu   sync.RWMutex
	byID map[string]*domain.Employee
}

func NewEmployeeRepository() *EmployeeRepository {
	return &EmployeeRepository{
		byID: make(map[string]*domain.Employee),
	}
}

func (r *EmployeeRepository) Save(_ context.Context, employee *domain.Employee) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.byID[employee.ID()] = employee.Clone()
	return nil
}

func (r *EmployeeRepository) FindByID(_ context.Context, id string) (*domain.Employee, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	employee, ok := r.byID[id]
	if !ok {
		return nil, kernel.ErrNotFound
	}

	return employee.Clone(), nil
}

func (r *EmployeeRepository) List(_ context.Context, filter domain.EmployeeFilter) ([]*domain.Employee, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	query := strings.ToLower(strings.TrimSpace(filter.Query))
	result := make([]*domain.Employee, 0, len(r.byID))
	for _, employee := range r.byID {
		if filter.Status != "" && string(employee.Status()) != filter.Status {
			continue
		}
		if query != "" {
			searchable := strings.ToLower(employee.ID() + " " + employee.FullName() + " " + employee.Email())
			if !strings.Contains(searchable, query) {
				continue
			}
		}
		result = append(result, employee.Clone())
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID() < result[j].ID() })
	return result, nil
}

type CertificateRepository struct {
	mu            sync.RWMutex
	byFingerprint map[string]*domain.CertificateRecord
	bySerial      map[string]*domain.CertificateRecord
}

func NewCertificateRepository() *CertificateRepository {
	return &CertificateRepository{
		byFingerprint: make(map[string]*domain.CertificateRecord),
		bySerial:      make(map[string]*domain.CertificateRecord),
	}
}

func (r *CertificateRepository) Save(_ context.Context, record *domain.CertificateRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	clone := record.Clone()
	r.byFingerprint[clone.Fingerprint()] = clone
	r.bySerial[clone.SerialNumber()] = clone
	return nil
}

func (r *CertificateRepository) FindByFingerprint(_ context.Context, fingerprint string) (*domain.CertificateRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	record, ok := r.byFingerprint[fingerprint]
	if !ok {
		return nil, kernel.ErrNotFound
	}

	return record.Clone(), nil
}

func (r *CertificateRepository) FindBySerial(_ context.Context, serial string) (*domain.CertificateRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	record, ok := r.bySerial[serial]
	if !ok {
		return nil, kernel.ErrNotFound
	}

	return record.Clone(), nil
}

func (r *CertificateRepository) List(_ context.Context, filter domain.CertificateFilter) ([]*domain.CertificateRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]*domain.CertificateRecord, 0, len(r.byFingerprint))
	for _, record := range r.byFingerprint {
		if filter.EmployeeID != "" && record.EmployeeID() != filter.EmployeeID {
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
