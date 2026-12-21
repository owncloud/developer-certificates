// Command partnerissue issues a leaf certificate for a closed-source partner app
// (design §11, enrollment spec §6). The partner-issuance workflow_dispatch
// workflow runs it with operator-supplied inputs; only users with write access to
// the repo can dispatch it, and that platform gate is the org-member
// authorization. The operator checks the partner's identity out of band before
// dispatching. All business logic lives in internal/enroll.PartnerProcess; this
// file is configuration and IO.
//
// Runs under the shared single-concurrency ledger lock (enrollment spec §2).
//
// Configuration (env, set by the workflow from inputs.* and the run context):
//
//	GITHUB_TOKEN          bot/App token (ledger write)
//	GITHUB_REPOSITORY     codesigning repo "owner/name" (set by Actions)
//	ISSUER_BOT_LOGIN      bot identity (required by the REST client; unused here)
//	CSR                   the partner's PEM CSR
//	PARTNER_ID            partner ID; the appId must be it or "<id>_<app>"
//	ACTOR, ACTOR_ID       github.actor / github.actor_id (audit trail)
//	RUN_REF               reference to this run, recorded as the ledger issueRef
//	GITHUB_STEP_SUMMARY   where the issued chain is written (set by Actions)
//	VAULT_*, INTERMEDIATE_KEY_PEM, INTERMEDIATE_CERT  see internal/signer/envsigner
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/owncloud/developer-certificates/internal/enroll"
	"github.com/owncloud/developer-certificates/internal/ghclient/rest"
	"github.com/owncloud/developer-certificates/internal/signer/envsigner"
)

// realClock is the production Clock.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatalf("partnerissue: %v", err)
	}
}

func run(ctx context.Context) error {
	gh, err := rest.New(rest.Config{
		Token:    os.Getenv("GITHUB_TOKEN"),
		BotLogin: os.Getenv("ISSUER_BOT_LOGIN"),
		Repo:     os.Getenv("GITHUB_REPOSITORY"),
	})
	if err != nil {
		return err
	}
	sgn, err := envsigner.New()
	if err != nil {
		return err
	}

	actorID, err := strconv.ParseInt(os.Getenv("ACTOR_ID"), 10, 64)
	if err != nil {
		return fmt.Errorf("ACTOR_ID %q is not a number: %w", os.Getenv("ACTOR_ID"), err)
	}
	req := enroll.PartnerRequest{
		CSR:       os.Getenv("CSR"),
		PartnerID: os.Getenv("PARTNER_ID"),
		Actor:     os.Getenv("ACTOR"),
		ActorID:   actorID,
		RunRef:    os.Getenv("RUN_REF"),
	}

	deps := enroll.Deps{GH: gh, Signer: sgn, Clock: realClock{}, Rand: rand.Reader}
	res, err := enroll.PartnerProcess(ctx, deps, req)
	if err != nil {
		return err
	}

	// The chain holds no secret, so it goes to both the log and the run summary
	// for the operator to hand over. The certificate is already in the ledger, so
	// from here on nothing may fail the run: a red run invites a re-run, which
	// would issue a second certificate.
	out := fmt.Sprintf("Certificate issued for `%s` (serial `%s`). Send the partner both certificates below: the leaf first, then the intermediate.\n\n```\n%s```\n",
		res.AppID, res.Serial, res.Chain)
	fmt.Print(out)
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
			log.Printf("partnerissue: warning: could not write the step summary (%v); copy the chain from the log above", err)
		}
	}
	log.Printf("partnerissue: issued %s for %s (partner %s, actor %s)", res.Serial, res.AppID, req.PartnerID, req.Actor)
	return nil
}
