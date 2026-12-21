package conformance

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestPrivilegedRevocationWorkflowInvariants pins the security-critical
// properties of the privileged revocation workflow (enrollment spec §5.2).
func TestPrivilegedRevocationWorkflowInvariants(t *testing.T) {
	assertDispatchOnlyLedgerWorkflow(t, "privileged-revocation.yml")
}

// TestPartnerIssuanceWorkflowInvariants pins the same properties for the partner
// issuance workflow (enrollment spec §6), plus that it runs only from main and
// only after approval in the partner-issuance environment.
func TestPartnerIssuanceWorkflowInvariants(t *testing.T) {
	assertDispatchOnlyLedgerWorkflow(t, "partner-issuance.yml")

	var wf struct {
		Jobs map[string]struct {
			If          string `yaml:"if"`
			Environment string `yaml:"environment"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(mustRead(t, repoPath(".github", "workflows", "partner-issuance.yml")), &wf); err != nil {
		t.Fatalf("parse partner-issuance.yml: %v", err)
	}
	if len(wf.Jobs) == 0 {
		t.Fatal("partner-issuance.yml: no jobs parsed")
	}
	for name, job := range wf.Jobs {
		if job.If != "github.ref == 'refs/heads/main'" {
			t.Errorf("partner-issuance.yml: job %s if = %q, want it restricted to refs/heads/main", name, job.If)
		}
		if job.Environment != "partner-issuance" {
			t.Errorf("partner-issuance.yml: job %s environment = %q, want partner-issuance (approval gate)", name, job.Environment)
		}
	}
}

// assertDispatchOnlyLedgerWorkflow checks an org-gated ledger workflow: it is
// workflow_dispatch-ONLY (no schedule, no issue trigger — external filing must
// never reach it), serialized under the shared ledger-write group (§2),
// minimally permissioned (design §10), SHA-pinned, and never expands an
// expression inside a run: script (operator inputs reach the shell only via env).
func assertDispatchOnlyLedgerWorkflow(t *testing.T, file string) {
	t.Helper()
	raw := mustRead(t, repoPath(".github", "workflows", file))

	// Parse the `on:` triggers as a free-form map so we can assert presence/absence.
	var top struct {
		On          map[string]yaml.Node `yaml:"on"`
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress bool   `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Steps []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &top); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}

	// workflow_dispatch is the ONLY trigger (the security property: dispatch-only).
	if _, ok := top.On["workflow_dispatch"]; !ok {
		t.Errorf("%s: must have a workflow_dispatch trigger", file)
	}
	for key := range top.On {
		if key != "workflow_dispatch" {
			t.Errorf("%s: unexpected trigger %q (must be workflow_dispatch-ONLY)", file, key)
		}
	}

	// Shared ledger-write group, never cancelled (§2).
	if top.Concurrency.Group != "ledger-write" {
		t.Errorf("%s: concurrency.group = %q, want ledger-write (shared, §2)", file, top.Concurrency.Group)
	}
	if top.Concurrency.CancelInProgress {
		t.Errorf("%s: cancel-in-progress must be false (§2)", file)
	}

	// Minimal permissions (design §10): the default GITHUB_TOKEN is used only by
	// actions/checkout, so it is read-only. The ledger write goes through the App token.
	if top.Permissions["contents"] != "read" {
		t.Errorf("%s: permissions[contents] = %q, want read", file, top.Permissions["contents"])
	}
	for key := range top.Permissions {
		if key != "contents" {
			t.Errorf("%s: unexpected permission %q (keep minimal, design §10)", file, key)
		}
	}

	// No template expansion inside run: scripts (script injection).
	for name, job := range top.Jobs {
		for i, step := range job.Steps {
			if strings.Contains(step.Run, "${{") {
				t.Errorf("%s: job %s step %d expands an expression in run:; pass it via env", file, name, i)
			}
		}
	}

	// Actions SHA-pinned (repo checklist).
	for _, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "- uses:") && !strings.Contains(l, "@") {
			t.Errorf("%s: uses without a pinned ref: %q", file, l)
		}
	}
}

// TestCRLRegeneratesAfterPrivilegedRevocation pins that crl.yml regenerates the
// CRL after a privileged revocation (spec §5.2 "Triggers CRL regeneration").
func TestCRLRegeneratesAfterPrivilegedRevocation(t *testing.T) {
	raw := mustRead(t, repoPath(".github", "workflows", "crl.yml"))
	var top struct {
		On struct {
			WorkflowRun struct {
				Workflows []string `yaml:"workflows"`
			} `yaml:"workflow_run"`
		} `yaml:"on"`
	}
	if err := yaml.Unmarshal(raw, &top); err != nil {
		t.Fatalf("parse crl.yml: %v", err)
	}
	found := false
	for _, w := range top.On.WorkflowRun.Workflows {
		if w == "privileged-revocation" {
			found = true
		}
	}
	if !found {
		t.Errorf("crl.yml workflow_run.workflows = %v, must include privileged-revocation (§5.2)", top.On.WorkflowRun.Workflows)
	}
}
