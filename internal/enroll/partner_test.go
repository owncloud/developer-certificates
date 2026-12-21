package enroll

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/owncloud/developer-certificates/internal/ghclient/fake"
	"github.com/owncloud/developer-certificates/internal/ledger"
)

const testPartner = "examplepartner"

func partnerReq(csrPEM string) PartnerRequest {
	return PartnerRequest{
		CSR:       csrPEM,
		PartnerID: testPartner,
		Actor:     "org-admin",
		ActorID:   777,
		RunRef:    "actions run 123",
	}
}

func seedLedger(t *testing.T, gh *fake.Client, l *ledger.Ledger) {
	t.Helper()
	data, err := l.Marshal()
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	gh.SetLedger(l.AppID, data)
}

func readLedger(t *testing.T, gh *fake.Client, appID string) *ledger.Ledger {
	t.Helper()
	data, _, err := gh.GetLedger(context.Background(), appID)
	if err != nil {
		t.Fatalf("read ledger %s: %v", appID, err)
	}
	l, err := ledger.Parse(data)
	if err != nil {
		t.Fatalf("parse ledger %s: %v", appID, err)
	}
	return l
}

func TestPartnerIssuesPrefixedApp(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	d, gh := harness(t, now)
	appID := testPartner + "_sharing"

	res, err := PartnerProcess(context.Background(), d, partnerReq(makeCSR(t, appID)))
	if err != nil {
		t.Fatalf("PartnerProcess: %v", err)
	}
	if res.AppID != appID {
		t.Errorf("AppID = %q, want %q", res.AppID, appID)
	}

	// The chain is leaf + intermediate, and the leaf carries the partner profile.
	rest := []byte(res.Chain)
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatalf("parse chain cert: %v", err)
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 {
		t.Fatalf("chain has %d certs, want 2 (leaf + intermediate)", len(certs))
	}
	leaf := certs[0]
	if leaf.Subject.CommonName != appID {
		t.Errorf("leaf CN = %q, want %q", leaf.Subject.CommonName, appID)
	}
	if got := leaf.Subject.OrganizationalUnit; len(got) != 1 || got[0] != "partner" {
		t.Errorf("leaf OU = %v, want [partner]", got)
	}
	if got := leaf.Subject.Organization; len(got) != 1 || got[0] != testPartner {
		t.Errorf("leaf O = %v, want [%s]", got, testPartner)
	}
	if err := leaf.CheckSignatureFrom(certs[1]); err != nil {
		t.Errorf("leaf not signed by the returned intermediate: %v", err)
	}

	l := readLedger(t, gh, appID)
	if l.Owner != (ledger.Owner{Origin: ledger.OriginPartner, Repo: testPartner}) {
		t.Errorf("ledger owner = %+v, want partner/%s", l.Owner, testPartner)
	}
	if len(l.Certificates) != 1 {
		t.Fatalf("ledger has %d certs, want 1", len(l.Certificates))
	}
	c := l.Certificates[0]
	if c.Serial != res.Serial {
		t.Errorf("ledger serial = %q, result serial = %q", c.Serial, res.Serial)
	}
	want := ledger.Requester{Origin: ledger.OriginGitHub, Login: "org-admin", UserID: 777}
	if c.Requester != want {
		t.Errorf("requester = %+v, want %+v", c.Requester, want)
	}
	if c.IssueRef != "actions run 123" {
		t.Errorf("issueRef = %q, want the run reference", c.IssueRef)
	}
	if len(gh.PostedComments) != 0 || len(gh.LabelsAdded) != 0 {
		t.Error("partner path must not touch issues")
	}
}

func TestPartnerAcceptsBarePartnerID(t *testing.T) {
	d, gh := harness(t, time.Now())
	if _, err := PartnerProcess(context.Background(), d, partnerReq(makeCSR(t, testPartner))); err != nil {
		t.Fatalf("PartnerProcess: %v", err)
	}
	if l := readLedger(t, gh, testPartner); l.Owner.Origin != ledger.OriginPartner {
		t.Errorf("owner origin = %q, want partner", l.Owner.Origin)
	}
}

func TestPartnerRenewalForSameOwner(t *testing.T) {
	d, gh := harness(t, time.Now())
	appID := testPartner + "_app"
	for i := 0; i < 2; i++ {
		if _, err := PartnerProcess(context.Background(), d, partnerReq(makeCSR(t, appID))); err != nil {
			t.Fatalf("issuance %d: %v", i+1, err)
		}
	}
	if n := len(readLedger(t, gh, appID).Certificates); n != 2 {
		t.Errorf("ledger has %d certs, want 2", n)
	}
}

// TestPartnerNormalizesFlattenedPEM covers a CSR pasted into the single-line
// workflow_dispatch input, where the browser turns newlines into spaces.
func TestPartnerNormalizesFlattenedPEM(t *testing.T) {
	d, _ := harness(t, time.Now())
	flat := strings.Join(strings.Fields(makeCSR(t, testPartner+"_app")), " ")
	if _, err := PartnerProcess(context.Background(), d, partnerReq(flat)); err != nil {
		t.Fatalf("PartnerProcess on flattened PEM: %v", err)
	}
}

func TestPartnerRejections(t *testing.T) {
	cases := []struct {
		name   string
		seed   *ledger.Ledger
		mutate func(*PartnerRequest)
		cn     string
		want   string // substring of the expected error
	}{
		{name: "missing prefix", cn: "otherapp", want: "must be"},
		{name: "prefix without separator", cn: testPartner + "app", want: "must be"},
		{name: "other partner's prefix", cn: "someoneelse_app", want: "must be"},
		{name: "invalid partner id (underscore)", cn: "bad_id_app", mutate: func(r *PartnerRequest) { r.PartnerID = "bad_id" }, want: "partner ID"},
		{name: "invalid partner id (uppercase)", cn: testPartner + "_app", mutate: func(r *PartnerRequest) { r.PartnerID = "ExamplePartner" }, want: "partner ID"},
		{name: "empty partner id", cn: testPartner + "_app", mutate: func(r *PartnerRequest) { r.PartnerID = "" }, want: "partner ID"},
		{name: "missing actor", cn: testPartner + "_app", mutate: func(r *PartnerRequest) { r.Actor = "" }, want: "actor"},
		{name: "missing actor id", cn: testPartner + "_app", mutate: func(r *PartnerRequest) { r.ActorID = 0 }, want: "actor"},
		{name: "missing run ref", cn: testPartner + "_app", mutate: func(r *PartnerRequest) { r.RunRef = "" }, want: "run reference"},
		{name: "invalid CN", cn: "Example_Partner_App", want: "not a valid appId"},
		{
			name: "reserved appId", cn: testPartner + "_app", want: "reserved",
			seed: &ledger.Ledger{AppID: testPartner + "_app", Reserved: true,
				Owner: ledger.Owner{Origin: ledger.OriginOwnCloud, Repo: "owncloud/core"}},
		},
		{
			name: "owned by a GitHub repo", cn: testPartner + "_app", want: "already owned",
			seed: &ledger.Ledger{AppID: testPartner + "_app",
				Owner: ledger.Owner{Origin: ledger.OriginGitHub, Repo: "someone/" + testPartner + "_app"}},
		},
		{
			name: "owned by another partner", cn: testPartner + "_app", want: "already owned",
			seed: &ledger.Ledger{AppID: testPartner + "_app",
				Owner: ledger.Owner{Origin: ledger.OriginPartner, Repo: "otherpartner"}},
		},
		{
			// A GitHub-origin entry whose repo field happens to equal the partner
			// id must not count as the same owner.
			name: "same repo string, different origin", cn: testPartner + "_app", want: "already owned",
			seed: &ledger.Ledger{AppID: testPartner + "_app",
				Owner: ledger.Owner{Origin: ledger.OriginGitHub, Repo: testPartner}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, gh := harness(t, time.Now())
			if tc.seed != nil {
				seedLedger(t, gh, tc.seed)
			}
			req := partnerReq(makeCSR(t, tc.cn))
			if tc.mutate != nil {
				tc.mutate(&req)
			}
			_, shaBefore, _ := gh.GetLedger(context.Background(), tc.cn)
			_, err := PartnerProcess(context.Background(), d, req)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
			_, shaAfter, _ := gh.GetLedger(context.Background(), tc.cn)
			if shaBefore != shaAfter {
				t.Error("ledger must be unchanged on rejection")
			}
		})
	}
}

func TestPartnerRejectsBadCSR(t *testing.T) {
	d, _ := harness(t, time.Now())
	if _, err := PartnerProcess(context.Background(), d, partnerReq("not a csr")); err == nil {
		t.Error("expected an error for a non-PEM CSR")
	}
}

// racingGH lands a competing ledger write just before the first PutLedger, the
// way a write outside the ledger-write group would.
type racingGH struct {
	*fake.Client
	raced bool
	rival *ledger.Ledger
}

func (r *racingGH) PutLedger(ctx context.Context, appID string, content []byte, prevSHA, msg string) error {
	if !r.raced {
		r.raced = true
		data, err := r.rival.Marshal()
		if err != nil {
			return err
		}
		r.Client.SetLedger(appID, data)
	}
	return r.Client.PutLedger(ctx, appID, content, prevSHA, msg)
}

// TestPartnerRechecksOwnerAfterConflict: when the write conflicts because
// someone else claimed the appId meanwhile, the retry must not append the
// partner's certificate to their ledger.
func TestPartnerRechecksOwnerAfterConflict(t *testing.T) {
	for _, rival := range []ledger.Owner{
		{Origin: ledger.OriginGitHub, Repo: "someone/" + testPartner + "_app"},
		{Origin: ledger.OriginOwnCloud, Repo: "owncloud/core"},
	} {
		t.Run(string(rival.Origin), func(t *testing.T) {
			d, gh := harness(t, time.Now())
			appID := testPartner + "_app"
			rg := &racingGH{Client: gh, rival: &ledger.Ledger{AppID: appID, Owner: rival,
				Reserved: rival.Origin == ledger.OriginOwnCloud}}
			d.GH = rg
			_, err := PartnerProcess(context.Background(), d, partnerReq(makeCSR(t, appID)))
			if err == nil || !strings.Contains(err.Error(), "already owned") && !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("err = %v, want an ownership error", err)
			}
			if l := readLedger(t, gh, appID); l.Owner != rival || len(l.Certificates) != 0 {
				t.Errorf("rival ledger changed: owner %+v, %d certs", l.Owner, len(l.Certificates))
			}
		})
	}
}

// TestPartnerRetriesPlainConflict: a conflict from an unrelated write to the
// same partner's ledger is still retried and succeeds.
func TestPartnerRetriesPlainConflict(t *testing.T) {
	d, gh := harness(t, time.Now())
	gh.FailNextPutWithConflict = true
	if _, err := PartnerProcess(context.Background(), d, partnerReq(makeCSR(t, testPartner+"_app"))); err != nil {
		t.Fatalf("PartnerProcess: %v", err)
	}
	if n := len(readLedger(t, gh, testPartner+"_app").Certificates); n != 1 {
		t.Errorf("ledger has %d certs, want 1", n)
	}
}

func TestPartnerRejectsSeveralCSRs(t *testing.T) {
	d, gh := harness(t, time.Now())
	old := strings.ReplaceAll(makeCSR(t, testPartner+"_old"), "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
	for name, input := range map[string]string{
		"two standard":       makeCSR(t, testPartner+"_old") + makeCSR(t, testPartner+"_new"),
		"NEW-labelled first": old + makeCSR(t, testPartner+"_new"),
	} {
		_, err := PartnerProcess(context.Background(), d, partnerReq(input))
		if err == nil || !strings.Contains(err.Error(), "one CSR") {
			t.Fatalf("%s: err = %v, want a one-CSR error", name, err)
		}
	}
	for _, id := range []string{testPartner + "_old", testPartner + "_new"} {
		if _, _, err := gh.GetLedger(context.Background(), id); err == nil {
			t.Errorf("ledger for %s was written", id)
		}
	}
}

// TestProcessRechecksOwnerAfterConflict: the self-service path re-applies its
// own ownership rule (ledger.Decide) after a conflict, and still accepts a
// same-repo ledger whatever its stored origin.
func TestProcessRechecksOwnerAfterConflict(t *testing.T) {
	cases := []struct {
		name    string
		rival   ledger.Owner
		wantErr bool
	}{
		{name: "other repo claimed meanwhile", rival: ledger.Owner{Origin: ledger.OriginGitHub, Repo: "someone/else"}, wantErr: true},
		{name: "same repo, origin not github", rival: ledger.Owner{Origin: "", Repo: testRepo}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, gh := harness(t, time.Now())
			iss := newIssue(makeCSR(t, testAppID), testRepo)
			gh.SetFile(testRepo, "appinfo/info.xml", []byte(testInfoXML))
			satisfyChallenge(t, d, gh, iss)
			iss.Labels = []string{LabelAwaitingChallenge}
			d.GH = &racingGH{Client: gh, rival: &ledger.Ledger{AppID: testAppID, Owner: tc.rival}}

			err := Process(context.Background(), d, iss)
			l := readLedger(t, gh, testAppID)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "already owned") {
					t.Fatalf("err = %v, want an ownership error", err)
				}
				if len(l.Certificates) != 0 {
					t.Errorf("rival ledger got %d certs, want 0", len(l.Certificates))
				}
				return
			}
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if len(l.Certificates) != 1 {
				t.Errorf("ledger has %d certs, want 1", len(l.Certificates))
			}
		})
	}
}
