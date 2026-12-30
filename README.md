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
| `invoice-2` | tenant-a | bob | 7000 | pending |

`GET` acts as `alice` (Employee), `POST .../approve` acts as `manager-1` (Manager) — see [What this deliberately does not do](#what-this-deliberately-does-not-do).

```bash
# the owner reads their own draft -> 200
curl -i http://127.0.0.1:3000/invoices/invoice-1

# someone else's pending invoice -> 403, not the owner
curl -i http://127.0.0.1:3000/invoices/invoice-2

# approve 7000 without MFA -> 403, above the limit
curl -i -X POST http://127.0.0.1:3000/invoices/invoice-2/approve

# approve 7000 with MFA -> 200
curl -i -X POST -H 'X-MFA-Verified: true' http://127.0.0.1:3000/invoices/invoice-2/approve

# the very same call again -> 403, the invoice is no longer pending
curl -i -X POST -H 'X-MFA-Verified: true' http://127.0.0.1:3000/invoices/invoice-2/approve
```

## Tests

```bash
cargo test                       # 7 unit tests driving the Cedar engine from Rust

cedar validate --schema ./policies/schema.cedarschema \
               --policies ./policies/invoices.cedar \
               --validation-mode strict --deny-warnings

cedar run-tests --schema policies/schema.cedarschema \
                --policies policies/invoices.cedar \
                --tests tests/authorization_tests.json   # 5 policy scenarios
```

Both Cedar steps, plus `cargo fmt --check`, `cargo check` and `cargo test`, run on every pull request in `.github/workflows/ci.yml`.

## What this deliberately does not do

- **No database.** Invoices live in an in-memory `HashMap` and are re-seeded on every start.
- **No real identity provider.** No JWT, no sessions: the acting user is hard-coded per handler (`alice` for reads, `manager-1` for approvals). `X-MFA-Verified` is a plain header anyone can set with `curl` — it shows how request context reaches the policy, it does not prove anything.
- **No policies for `create` and `delete`.** Both actions exist in the schema; with no `permit`, Cedar denies them by default.
- **`status` and `role` are plain strings** in the schema: a wrong attribute *name* fails validation, a wrong *value* (`"pendng"`) does not.
- **No audit log, persistence or rate limiting.** Policies are re-read from disk on every request.
