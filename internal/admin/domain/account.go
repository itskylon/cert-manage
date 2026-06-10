package domain

import "errors"

type AccountStatus string

const (
	AccountStatusActive   AccountStatus = "active"
	AccountStatusDisabled AccountStatus = "disabled"
)

type AdminAccount struct {
	username        string
	passwordHash    string
	passwordSalt    string
	displayName     string
	email           string
	locale          string
	status          AccountStatus
	roleIDs         []string
	lastCertificate string
	lastFingerprint string
}

func NewAdminAccount(username, passwordHash, passwordSalt, displayName, email, locale string, roleIDs []string) (*AdminAccount, error) {
	if username == "" {
		return nil, errors.New("admin username is required")
	}
	if passwordHash == "" {
		return nil, errors.New("admin password hash is required")
	}
	if passwordSalt == "" {
		return nil, errors.New("admin password salt is required")
	}
	if displayName == "" {
		return nil, errors.New("admin display name is required")
	}
	if email == "" {
		return nil, errors.New("admin email is required")
	}

	account := &AdminAccount{
		username:     username,
		passwordHash: passwordHash,
		passwordSalt: passwordSalt,
		displayName:  displayName,
		email:        email,
		locale:       normalizeLocale(locale),
		status:       AccountStatusActive,
		roleIDs:      append([]string(nil), roleIDs...),
	}
	if len(account.roleIDs) == 0 {
		return nil, errors.New("at least one admin role is required")
	}
	return account, nil
}

func (a *AdminAccount) Username() string {
	return a.username
}

func (a *AdminAccount) PasswordHash() string {
	return a.passwordHash
}

func (a *AdminAccount) PasswordSalt() string {
	return a.passwordSalt
}

func (a *AdminAccount) DisplayName() string {
	return a.displayName
}

func (a *AdminAccount) Email() string {
	return a.email
}

func (a *AdminAccount) Locale() string {
	return a.locale
}

func (a *AdminAccount) Status() AccountStatus {
	return a.status
}

func (a *AdminAccount) RoleIDs() []string {
	return append([]string(nil), a.roleIDs...)
}

func (a *AdminAccount) LastCertificateID() string {
	return a.lastCertificate
}

func (a *AdminAccount) LastCertificateFingerprint() string {
	return a.lastFingerprint
}

func (a *AdminAccount) UpdateProfile(passwordHash, passwordSalt, displayName, email, locale string, roleIDs []string) error {
	if passwordHash == "" {
		return errors.New("admin password hash is required")
	}
	if passwordSalt == "" {
		return errors.New("admin password salt is required")
	}
	if displayName == "" {
		return errors.New("admin display name is required")
	}
	if email == "" {
		return errors.New("admin email is required")
	}
	if len(roleIDs) == 0 {
		return errors.New("at least one admin role is required")
	}

	a.passwordHash = passwordHash
	a.passwordSalt = passwordSalt
	a.displayName = displayName
	a.email = email
	a.locale = normalizeLocale(locale)
	a.roleIDs = append([]string(nil), roleIDs...)
	a.status = AccountStatusActive
	return nil
}

func (a *AdminAccount) MarkCertificate(certificateID, fingerprint string) {
	a.lastCertificate = certificateID
	a.lastFingerprint = fingerprint
}

func (a *AdminAccount) Disable() {
	a.status = AccountStatusDisabled
}

func (a *AdminAccount) Enable() {
	a.status = AccountStatusActive
}

func (a *AdminAccount) Clone() *AdminAccount {
	clone := *a
	clone.roleIDs = append([]string(nil), a.roleIDs...)
	return &clone
}
