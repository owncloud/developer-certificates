package enroll

import (
	"context"
	"crypto/x509"
	"fmt"
	"regexp"
	"strings"

	"github.com/owncloud/developer-certificates/internal/appid"
	"github.com/owncloud/developer-certificates/internal/certtmpl"
	"github.com/owncloud/developer-certificates/internal/csr"
	"github.com/owncloud/developer-certificates/internal/ledger"
	"github.com/owncloud/developer-certificates/internal/signer"
)

// PartnerIDPattern is the allowed form of a partner ID. It has no "_" so the
// boundary between the partner prefix and the app part of an appId is never
// ambiguous, and every partner ID is itself a valid appId.
const PartnerIDPattern = `^[a-z][a-z0-9]{2,31}$`

var partnerIDRe = regexp.MustCompile(PartnerIDPattern)

// PartnerRequest is one partner issuance (enrollment spec §6), populated by
// cmd/partnerissue from workflow_dispatch inputs and the run context.
type PartnerRequest struct {
	CSR       string // PEM; newlines may have been flattened to spaces
	PartnerID string // the ledger owner for this partner, e.g. "examplepartner"
	Actor     string // github.actor who dispatched the run (audit trail)
	ActorID   int64  // github.actor_id
	RunRef    string // reference to the dispatching run, stored as issueRef
}

// PartnerResult is what the operator hands back to the partner.
type PartnerResult struct {
	AppID  string
	Serial string
	Chain  string // leaf PEM followed by the intermediate PEM
}

// PartnerProcess issues a leaf for a closed-source partner app (design §11,
// enrollment spec §6). There is no repository to run the nonce challenge
// against: control is established out of band by the operator, and the
// workflow_dispatch write-access gate is the authorization. Everything else is
// the same as the self-service path: CSR and appId validation, the FCFS ledger
// check, the same intermediate and leaf profile (with OU=partner, O=<partner
// ID>), and an entry in the public ledger.
//
// The appId must be the partner ID itself or "<partnerID>_<app>". Every failure
// is a hard error and leaves the ledger untouched; there is no issue to comment on.
func PartnerProcess(ctx context.Context, d Deps, req PartnerRequest) (*PartnerResult, error) {
	if !partnerIDRe.MatchString(req.PartnerID) {
		return nil, fmt.Errorf("partner: partner ID %q does not match %s", req.PartnerID, PartnerIDPattern)
	}
	if req.Actor == "" || req.ActorID <= 0 {
		return nil, fmt.Errorf("partner: actor and actor ID are required")
	}
	if strings.TrimSpace(req.RunRef) == "" {
		return nil, fmt.Errorf("partner: run reference is required")
	}

	pemCSR, err := normalizeCSRPEM(req.CSR)
	if err != nil {
		return nil, err
	}
	parsed, err := csr.Parse(pemCSR)
	if err != nil {
		return nil, fmt.Errorf("partner: %w", err)
	}
	appID, err := appid.ValidateStrict(parsed.Subject.CommonName)
	if err != nil {
		return nil, fmt.Errorf("partner: CSR CommonName %q is not a valid appId (%s)", parsed.Subject.CommonName, appid.Pattern)
	}
	if appID != req.PartnerID && !strings.HasPrefix(appID, req.PartnerID+"_") {
		return nil, fmt.Errorf("partner: appId %q must be %q or start with %q", appID, req.PartnerID, req.PartnerID+"_")
	}

	owner := ledger.Owner{Origin: ledger.OriginPartner, Repo: req.PartnerID}
	existing, prevSHA, err := d.loadLedger(ctx, appID)
	if err != nil {
		return nil, err
	}
	if err := checkOwner(appID, existing, owner); err != nil {
		return nil, fmt.Errorf("partner: %w", err)
	}

	issuerCert := d.Signer.IssuerCertificate()
	tmpl, err := certtmpl.Leaf(d.Rand, certtmpl.Inputs{
		AppID:     appID,
		Owner:     req.PartnerID,
		Origin:    string(ledger.OriginPartner),
		PublicKey: parsed.PublicKey,
		NotBefore: d.Clock.Now(),
		Issuer:    issuerCert,
	})
	if err != nil {
		return nil, fmt.Errorf("partner: build leaf template: %w", err)
	}
	der, err := d.Signer.Sign(ctx, tmpl, parsed.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("partner: sign leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("partner: parse issued leaf: %w", err)
	}

	serial := signer.FormatSerial(leaf.SerialNumber)
	entry := ledger.Certificate{
		Serial:      serial,
		Fingerprint: signer.Fingerprint(der),
		NotBefore:   ledger.Timestamp(leaf.NotBefore),
		NotAfter:    ledger.Timestamp(leaf.NotAfter),
		Requester: ledger.Requester{
			Origin: ledger.OriginGitHub,
			Login:  req.Actor,
			UserID: req.ActorID,
		},
		IssueRef: req.RunRef,
		Status:   ledger.StatusActive,
	}
	recheck := func(l *ledger.Ledger) error { return checkOwner(appID, l, owner) }
	if err := d.commitLedger(ctx, appID, owner, entry, existing, prevSHA, recheck); err != nil {
		return nil, err
	}

	chain := string(signer.EncodePEM(der)) + string(signer.EncodePEM(issuerCert.Raw))
	return &PartnerResult{AppID: appID, Serial: serial, Chain: chain}, nil
}

const (
	csrBegin = "-----BEGIN CERTIFICATE REQUEST-----"
	csrEnd   = "-----END CERTIFICATE REQUEST-----"
)

// normalizeCSRPEM rebuilds a PEM CSR whose line breaks were lost, which is what
// a browser does to text pasted into a single-line workflow_dispatch input. It
// keeps only the base64 between the markers and re-wraps it. Input without both
// markers is returned unchanged so csr.Parse reports it; input with more than
// one PEM block is an error, so the run never signs a CSR the operator did not
// mean.
func normalizeCSRPEM(s string) ([]byte, error) {
	// Count every PEM block, not just this label, so a second CSR under another
	// label (e.g. "NEW CERTIFICATE REQUEST") cannot ride along unnoticed.
	if strings.Count(s, "-----BEGIN ") > 1 {
		return nil, fmt.Errorf("partner: the input holds more than one PEM block; dispatch one CSR per run")
	}
	i := strings.Index(s, csrBegin)
	j := strings.Index(s, csrEnd)
	if i < 0 || j < i {
		return []byte(s), nil
	}
	body := strings.Join(strings.Fields(s[i+len(csrBegin):j]), "")
	var b strings.Builder
	b.WriteString(csrBegin + "\n")
	for len(body) > 64 {
		b.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	if body != "" {
		b.WriteString(body + "\n")
	}
	b.WriteString(csrEnd + "\n")
	return []byte(b.String()), nil
}
