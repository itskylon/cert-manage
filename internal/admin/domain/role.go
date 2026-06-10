package domain

import "errors"

type Role struct {
	id          string
	name        string
	permissions []string
	system      bool
}

func NewRole(id, name string, permissions []string, system bool) (*Role, error) {
	if id == "" {
		return nil, errors.New("role id is required")
	}
	if name == "" {
		return nil, errors.New("role name is required")
	}
	if len(permissions) == 0 {
		return nil, errors.New("role permissions are required")
	}

	return &Role{
		id:          id,
		name:        name,
		permissions: uniqueStrings(permissions),
		system:      system,
	}, nil
}

func (r *Role) ID() string {
	return r.id
}

func (r *Role) Name() string {
	return r.name
}

func (r *Role) Permissions() []string {
	return append([]string(nil), r.permissions...)
}

func (r *Role) IsSystem() bool {
	return r.system
}

func (r *Role) Clone() *Role {
	clone := *r
	clone.permissions = append([]string(nil), r.permissions...)
	return &clone
}
