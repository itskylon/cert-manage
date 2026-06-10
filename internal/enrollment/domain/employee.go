package domain

import "errors"

var ErrEmployeeNotEligible = errors.New("employee not eligible for certificate issuance")

type EmployeeStatus string

const (
	EmployeeStatusActive     EmployeeStatus = "active"
	EmployeeStatusSuspended  EmployeeStatus = "suspended"
	EmployeeStatusTerminated EmployeeStatus = "terminated"
)

type Employee struct {
	id       string
	fullName string
	email    string
	status   EmployeeStatus
}

func NewEmployee(id, fullName, email string) (*Employee, error) {
	if id == "" {
		return nil, errors.New("employee id is required")
	}
	if fullName == "" {
		return nil, errors.New("employee full name is required")
	}
	if email == "" {
		return nil, errors.New("employee email is required")
	}

	return &Employee{
		id:       id,
		fullName: fullName,
		email:    email,
		status:   EmployeeStatusActive,
	}, nil
}

func (e *Employee) ID() string {
	return e.id
}

func (e *Employee) FullName() string {
	return e.fullName
}

func (e *Employee) Email() string {
	return e.email
}

func (e *Employee) Status() EmployeeStatus {
	return e.status
}

func (e *Employee) Activate() {
	e.status = EmployeeStatusActive
}

func (e *Employee) Suspend() {
	e.status = EmployeeStatusSuspended
}

func (e *Employee) Terminate() {
	e.status = EmployeeStatusTerminated
}

func (e *Employee) CanReceiveCertificate() bool {
	return e.status == EmployeeStatusActive
}

func (e *Employee) ValidateEligibleForCertificate() error {
	if !e.CanReceiveCertificate() {
		return ErrEmployeeNotEligible
	}

	return nil
}

func (e *Employee) Clone() *Employee {
	clone := *e
	return &clone
}
