# Partner issuance (operator runbook)

Closed-source partner apps have no public repository the issuer bot can run the
challenge against, so their certificates are issued by an ownCloud operator with
the `partner-issuance` workflow (design §11, enrollment spec §6). The certificate
is the same as a self-service one apart from `OU=partner` and `O=<partner ID>`,
and it is recorded in the same public ledger.

## Before you dispatch

1. **Check who sent the CSR.** It must come from the partner's authorized
   contact under the partner contract, through a channel you trust. The workflow
   cannot check this for you; it only records that you said you did.
2. **Pick the partner ID.** Lowercase letters and digits, 3 to 32 characters, no
   underscore. Reuse the ID the partner already has in the ledger
   (`owner.repo` of their `partner` entries); a new ID creates a new owner.
3. **Check the CSR.** `openssl req -in app.csr -noout -subject -verify` must
   print `verify OK`, and the CN must be the partner ID itself or
   `<partner ID>_<app>`, and must equal the `<id>` in the app's
   `appinfo/info.xml`. The key must be EC P-384 (or RSA of at least 3072 bits).

## Approval

Every run waits in the `partner-issuance` environment until a member of
`@owncloud/security-maintainers` approves it, and only `main` may deploy to that
environment. Ask one of them to review the run before you expect a
certificate. The environment is set up in the repository settings:

```sh
gh api -X PUT repos/owncloud/developer-certificates/environments/partner-issuance \
  --input - <<'JSON'
{
  "reviewers": [{"type": "Team", "id": 18265206}],
  "prevent_self_review": false,
  "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}
}
JSON
gh api -X POST repos/owncloud/developer-certificates/environments/partner-issuance/deployment-branch-policies \
  -f name=main -f type=branch
```

`18265206` is the id of `owncloud/security-maintainers`.

## Issue

Actions → **partner-issuance** → *Run workflow*, one run per CSR:

- `partner_id`: the partner ID
- `csr`: the full PEM, including the `BEGIN`/`END` lines. Line breaks lost when
  pasting are fine.
- `identity_checked`: tick it once step 1 is done

Or from a shell, which keeps the line breaks:

```sh
gh workflow run partner-issuance.yml -R owncloud/developer-certificates \
  -f partner_id=<partner ID> -f csr="$(cat app.csr)" -f identity_checked=true
```

Dispatch from `main`; on any other branch both jobs are skipped. The run fails
without writing anything if the input holds more than one CSR, the CN does not
fit the partner ID, the appId is reserved, or the appId already belongs to a
different owner. A second run for the same appId and partner ID adds another
certificate (renewal or key rollover), so re-run a red run only after checking
the ledger.

Waiting for approval holds nothing up: the `approve` job has no lock. Once it
is approved, the `issue` job joins the `ledger-write` concurrency group it
shares with the issuer bot, which polls every 10 minutes, and GitHub keeps only
one waiting job per group. If `issue` ends as **cancelled** without having
started, a newer run replaced it while it was waiting. Nothing was issued;
dispatch it again.

The prefix is a convention, not a reservation (design §11): anyone with a
public repository can claim `<partner ID>_<app>` through the self-service bot
first. If a run fails because the appId is already owned, check the ledger
entry before assuming a mistake.

## Hand over

The run summary shows the leaf certificate followed by the intermediate. Send
both to the partner contact. The ledger entry is public, so the partner ID and
appId are visible to anyone; a partner who needs no public footprint at all has
to be handled outside this workflow (design §11).
