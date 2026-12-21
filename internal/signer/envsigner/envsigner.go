// Package envsigner builds the production leaf signer from the environment the
// issuing workflows set (design §19 / bootstrap design §2.1). It is shared by
// cmd/issuer and cmd/partnerissue so both pick the intermediate key the same way.
package envsigner

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/owncloud/developer-certificates/internal/signer"
	pemsigner "github.com/owncloud/developer-certificates/internal/signer/pem"
	"github.com/owncloud/developer-certificates/internal/signer/vault"
)

// New selects the signer by configuration:
//   - VAULT_ADDR set        → Vault Transit (preferred; key never enters runner)
//   - INTERMEDIATE_KEY_PEM  → raw PEM intermediate key (weaker fallback, risk R1)
//   - otherwise             → hard error (never sign with a throwaway key)
//
// INTERMEDIATE_CERT is the path to the intermediate CA PEM in both cases.
func New() (signer.Signer, error) {
	// Load INTERMEDIATE_CERT inside each branch (mirroring crlgen) so that when
	// no signer is configured the caller gets the clear "no signer configured"
	// message rather than a cert-load error masking the real misconfiguration.
	if os.Getenv("VAULT_ADDR") != "" {
		issuerCert, err := loadCert(os.Getenv("INTERMEDIATE_CERT"))
		if err != nil {
			return nil, err
		}
		return vault.New(vault.Config{
			Address: os.Getenv("VAULT_ADDR"),
			Token:   os.Getenv("VAULT_TOKEN"),
			KeyName: os.Getenv("VAULT_TRANSIT_KEY"),
		}, issuerCert)
	}
	if os.Getenv("INTERMEDIATE_KEY_PEM") != "" {
		issuerCert, err := loadCert(os.Getenv("INTERMEDIATE_CERT"))
		if err != nil {
			return nil, err
		}
		return pemsigner.New(pemsigner.Config{KeyPEM: os.Getenv("INTERMEDIATE_KEY_PEM"), Issuer: issuerCert})
	}
	return nil, fmt.Errorf("no signer configured (set VAULT_ADDR or INTERMEDIATE_KEY_PEM)")
}

// loadCert reads and parses a PEM certificate from path.
func loadCert(path string) (*x509.Certificate, error) {
	if path == "" {
		return nil, fmt.Errorf("INTERMEDIATE_CERT is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read intermediate cert: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("intermediate cert %q is not a PEM CERTIFICATE", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse intermediate cert: %w", err)
	}
	return cert, nil
}
