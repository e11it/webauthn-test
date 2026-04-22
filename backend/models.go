package main

import (
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type EnrollmentStatus string

const (
	EnrollmentPending   EnrollmentStatus = "pending"
	EnrollmentApproved  EnrollmentStatus = "approved"
	EnrollmentRejected  EnrollmentStatus = "rejected"
	EnrollmentCompleted EnrollmentStatus = "completed"
)

type EnrollmentRequest struct {
	ID              string           `json:"id"`
	Label           string           `json:"label"`
	Status          EnrollmentStatus `json:"status"`
	EnrollmentToken string           `json:"-"`
	TokenShownAt    *time.Time       `json:"-"`
	TokenExpiresAt  *time.Time       `json:"tokenExpiresAt,omitempty"`
	DeviceID        []byte           `json:"-"`
	CreatedAt       time.Time        `json:"createdAt"`
	ApprovedAt      *time.Time       `json:"approvedAt,omitempty"`
}

type Device struct {
	ID        []byte    `json:"id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"createdAt"`
}

type StoredCredential struct {
	ID              []byte
	DeviceID        []byte
	PublicKey       []byte
	AttestationType string
	Transport       []string
	Flags           uint8
	SignCount       uint32
	CreatedAt       time.Time
}

type WebAuthnUser struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u WebAuthnUser) WebAuthnID() []byte {
	return u.ID
}

func (u WebAuthnUser) WebAuthnName() string {
	return u.Name
}

func (u WebAuthnUser) WebAuthnDisplayName() string {
	return u.DisplayName
}

func (u WebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.Credentials
}
