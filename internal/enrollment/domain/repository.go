package domain

import "context"

type EmployeeFilter struct {
	Query  string
	Status string
}

type EmployeeRepository interface {
	Save(context.Context, *Employee) error
	FindByID(context.Context, string) (*Employee, error)
	List(context.Context, EmployeeFilter) ([]*Employee, error)
}

type CertificateFilter struct {
	EmployeeID string
	Status     string
}

type CertificateRepository interface {
	Save(context.Context, *CertificateRecord) error
	FindByFingerprint(context.Context, string) (*CertificateRecord, error)
	FindBySerial(context.Context, string) (*CertificateRecord, error)
	List(context.Context, CertificateFilter) ([]*CertificateRecord, error)
}
