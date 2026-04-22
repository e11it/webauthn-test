package main

import (
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func newApp(cfg Config) (*App, error) {
	store, err := newStore(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	web, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     []string{cfg.RPOrigin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			ResidentKey:             protocol.ResidentKeyRequirementRequired,
			UserVerification:        protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferDirectAttestation,
	})
	if err != nil {
		return nil, err
	}
	return &App{cfg: cfg, store: store, web: web}, nil
}

func newHandler(cfg Config) (http.Handler, error) {
	app, err := newApp(cfg)
	if err != nil {
		return nil, err
	}
	return app.routes(), nil
}
