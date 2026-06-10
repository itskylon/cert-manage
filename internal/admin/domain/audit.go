package domain

import (
	"errors"
	"time"
)

var ErrAdminCertificateAlreadyRevoked = errors.New("admin certificate already revoked")

type AuditEntry struct {
	id           string
	actor        string
	action       string
	resourceType string
	resourceID   string
	messageZH    string
	messageEN    string
	occurredAt   time.Time
}

func NewAuditEntry(id, actor, action, resourceType, resourceID, messageZH, messageEN string, occurredAt time.Time) (*AuditEntry, error) {
	if id == "" {
		return nil, errors.New("audit id is required")
	}
	if actor == "" {
		return nil, errors.New("audit actor is required")
	}
	if action == "" {
		return nil, errors.New("audit action is required")
	}
	if resourceType == "" {
		return nil, errors.New("audit resource type is required")
	}
	if resourceID == "" {
		return nil, errors.New("audit resource id is required")
	}
	if messageZH == "" || messageEN == "" {
		return nil, errors.New("audit messages are required")
	}

	return &AuditEntry{
		id:           id,
		actor:        actor,
		action:       action,
		resourceType: resourceType,
		resourceID:   resourceID,
		messageZH:    messageZH,
		messageEN:    messageEN,
		occurredAt:   occurredAt.UTC(),
	}, nil
}

func (e *AuditEntry) ID() string {
	return e.id
}

func (e *AuditEntry) Actor() string {
	return e.actor
}

func (e *AuditEntry) Action() string {
	return e.action
}

func (e *AuditEntry) ResourceType() string {
	return e.resourceType
}

func (e *AuditEntry) ResourceID() string {
	return e.resourceID
}

func (e *AuditEntry) MessageZH() string {
	return e.messageZH
}

func (e *AuditEntry) MessageEN() string {
	return e.messageEN
}

func (e *AuditEntry) OccurredAt() time.Time {
	return e.occurredAt
}

func (e *AuditEntry) Clone() *AuditEntry {
	clone := *e
	return &clone
}
