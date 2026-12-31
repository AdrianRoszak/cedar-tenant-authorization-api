# Cedar Tenant Authorization API

A small multi-tenant REST API for invoice approval in which **every authorization rule lives in Cedar** (policy files + schema) instead of in application code. It is a playground for policy-as-code, schema validation and policy regression tests.

> Educational playground, not production-ready — see [What this deliberately does not do](#what-this-deliberately-does-not-do).

## How it works

```
  HTTP request                  axum handler                    Cedar engine
  ────────────                  ────────────                    ────────────
  GET  /invoices/invoice-1      build a Request:                Authorizer::is_authorized(
  POST /invoices/{id}/approve     principal = User                request,
  X-MFA-Verified: true   ──▶      action    = read          ──▶   policies,
                                  resource  = Invoice             entities)
                                  context   = { mfa_verified }         │
                                                                       │
                                           200 OK  ◀──── Allow ─────────┤
                                           403     ◀──── Deny ──────────┘
```

- `policies/invoices.cedar` — the rules
- `policies/schema.cedarschema` — entity types, attributes and actions, so a typo in an attribute name fails validation
- `tests/authorization_tests.json` — regression suite executed by the Cedar CLI
- `src/authorization/mod.rs` — turns HTTP data into a Cedar request and entities

## Policies

| `@id` | effect | rule |
| --- | --- | --- |
| `cross-tenant` | forbid | principal and resource must share `tenant_id` |
| `suspended-user` | forbid | a suspended user can do nothing |
| `owner-draft-access` | permit | the owner may `read` / `edit` their own invoice, and only while it is `draft` |
| `manager-finance-approval` | permit | `Manager` / `Finance` may `approve` a `pending` invoice if `amount <= 5000` or MFA is verified |

A `forbid` always wins over a `permit`, so a suspended owner from another tenant is denied by two rules at once.

## Why not if/else?

Because "who may do what" is a product rule, not code. Changing the approval limit from 5000 to 3000 touches one line of `policies/invoices.cedar` plus one regression test, and `src/main.rs` is not modified at all. The same policy file is also checked against the schema by `cedar validate` in CI, so a rule that references a non-existent attribute fails the build instead of quietly allowing everything.

## Run locally

```bash
cargo run
```

Seeded data:

| invoice | tenant | owner | amount | status |
| --- | --- | --- | --- | --- |
| `invoice-1` | tenant-a | alice | 1000 | draft |
| `invoice-2` | tenant-a | dave | 7000 | pending |
| `invoice-3` | tenant-a | alice | 2500 | archived |

| user | role |
| --- | --- |
| `alice` | Employee |
| `dave` | Employee |
| `bob` | Finance |
| `cloe` | Manager |

`GET` acts as `alice` and `POST .../approve` acts as `cloe`, unless the request picks another user with the `X-User-Id` header — see [What this deliberately does not do](#what-this-deliberately-does-not-do).

```bash
# alice reads her own draft -> 200
curl -i http://127.0.0.1:3000/invoices/invoice-1

# alice reads dave's pending invoice -> 403, she is not the owner
curl -i http://127.0.0.1:3000/invoices/invoice-2

# alice reads her own archived invoice -> 403, only drafts are readable
curl -i http://127.0.0.1:3000/invoices/invoice-3

# bob (Finance) approves 7000 without MFA -> 403, above the limit
curl -i -X POST -H 'X-User-Id: bob' http://127.0.0.1:3000/invoices/invoice-2/approve

# cloe (Manager) approves 7000 with MFA -> 200
curl -i -X POST -H 'X-MFA-Verified: true' http://127.0.0.1:3000/invoices/invoice-2/approve

# the very same call again -> 403, the invoice is no longer pending
curl -i -X POST -H 'X-MFA-Verified: true' http://127.0.0.1:3000/invoices/invoice-2/approve

# an unknown acting user -> 401
curl -i -X POST -H 'X-User-Id: zbyszek' http://127.0.0.1:3000/invoices/invoice-2/approve
```

## Tests

```bash
cargo test                       # 9 unit tests driving the Cedar engine from Rust

cedar validate --schema ./policies/schema.cedarschema \
               --policies ./policies/invoices.cedar \
               --validation-mode strict --deny-warnings

cedar run-tests --schema policies/schema.cedarschema \
                --policies policies/invoices.cedar \
                --tests tests/authorization_tests.json   # 5 policy scenarios
```

Both Cedar steps, plus `cargo fmt --check`, `cargo check` and `cargo test`, run on every pull request in `.github/workflows/ci.yml`.

## Git hooks

`lefthook.yml` formats the code on every commit and runs the suites on every push, so the CI checks fail locally first:

```bash
brew install lefthook   # once per machine
lefthook install        # once per clone — hooks are not cloned with the repository
```

## What this deliberately does not do

- **No database.** Invoices live in an in-memory `HashMap` and are re-seeded on every start.
- **No real identity provider.** No JWT, no sessions: the acting user comes from an `X-User-Id` header (defaulting to `alice` for reads and `cloe` for approvals) and `X-MFA-Verified` is a second plain header anyone can set with `curl`. Unknown ids get a `401` from the handler. Both headers show how identity and request context reach the policy; neither proves anything.
- **No policies for `create` and `delete`.** Both actions exist in the schema; with no `permit`, Cedar denies them by default.
- **`status` and `role` are plain strings** in the schema: a wrong attribute *name* fails validation, a wrong *value* (`"pendng"`) does not.
- **No audit log, persistence or rate limiting.** Policies are re-read from disk on every request.
