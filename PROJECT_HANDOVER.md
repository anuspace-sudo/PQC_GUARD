# PQC GUARD — PROJECT HANDOVER DOCUMENT

## 1. Project Overview

**Project Name:** PQC Guard  
**Purpose:** A specialized Post-Quantum Cryptography (PQC) security assessment and migration-assistance platform.

PQC Guard helps organizations understand whether their websites and applications use cryptography that could become vulnerable to future quantum computers.

It also identifies conventional security issues and helps organizations plan and simulate migration to quantum-resistant cryptography.

### Main workflow

1. Website Assessment
2. Digital Twin & Migration Simulation
3. Approved PQC Migration

**Important:** Never claim that URL-only scanning discovers every internal cryptographic operation. Deeper analysis requires authorized source-code, configuration, dependency, or agent access.

---

## 2. Technology Stack

| Component | Technology |
|---|---|
| Backend | Python 3.13, FastAPI |
| Frontend | React, TypeScript, Vite |
| Database | PostgreSQL |
| Cache and rate limiting | Redis |
| Reverse proxy | Nginx |
| Containers | Docker, Docker Compose |
| Database migrations | Alembic |
| ORM | SQLAlchemy 2.x |
| Validation | Pydantic |
| Cryptographic inspection | Python SSL, sockets, OpenSSL |
| Dependency graph | NetworkX |
| Conventional vulnerability analysis | Trivy, OSV (planned/integration as appropriate) |
| Performance testing | Locust and Python benchmarks |

---

## 3. Architecture

Backend structure:

```text
backend/
└── app/
    ├── api/
    │   ├── routes/
    │   └── dependencies/
    ├── services/
    │   ├── ownership/
    │   ├── scanning/
    │   ├── cbom/
    │   ├── vulnerability/
    │   ├── graph/
    │   ├── digital_twin/
    │   ├── simulation/
    │   ├── migration/
    │   └── reporting/
    ├── models/
    ├── schemas/
    ├── repositories/
    ├── workers/
    ├── security/
    ├── audit/
    ├── core/
    └── tests/
```

The actual workspace is:

`D:\PQC Guard`

Inspect the existing repository before changing its structure.

---

## 4. Implementation Completed So Far

### Foundation

- FastAPI backend foundation.
- React frontend dashboard.
- PostgreSQL and Redis integration.
- Docker Compose infrastructure.
- Nginx reverse proxy.
- Alembic migration configuration.
- Health checks and application configuration.

### Authentication and Security

- User registration and login.
- Pending account approval.
- Administrator functionality.
- Argon2id password hashing.
- JWT authentication.
- CSRF protection.
- Rate limiting using Redis.
- Audit logging.
- Trusted proxy configuration.
- Administrator bootstrap mechanism.
- One-time local administrator recovery in source; it requires an additive
  migration and separately provisioned secret and is not deployed to the
  currently running application.

Administrator recovery is a local CLI only, not a public self-promotion
endpoint. It rate-limits through Redis, requires a separately configured
high-entropy recovery credential and typed target confirmation, and atomically
promotes only an existing pending member while preserving any active
administrator. The consumed state and audit event are committed with the role
change. Recovery has not been run, and its migration/configuration have not been
applied to the running application.

### Website Ownership Verification

- Website registration.
- URL normalization.
- Public DNS validation.
- DNS-based ownership verification.
- Single-use verification challenges.
- Challenge expiration and resend protection.
- Encrypted challenge token storage.
- Ownership transfer and re-verification handling.

### Part A — Assessment Foundation

Implemented according to the previous Copilot report:

- Assessment creation.
- Explicit authorization confirmation.
- Verified website ownership checks.
- PostgreSQL-backed assessment records.
- Assessment observations.
- Assessment findings.
- Evidence relationships.
- Assessment listing and status endpoints.
- Request integrity and database constraints.
- Idempotency protections.

### Part B — Secure TLS Scanner

Implemented according to the previous Copilot report:

- DNS A and AAAA resolution.
- Public IP validation.
- IP-pinned connections.
- TLS 1.2 and TLS 1.3 inspection.
- Certificate information collection.
- Negotiated cipher-suite collection.
- Bounded connection timeouts.
- Restricted concurrency.
- No HTTP crawling or redirects.
- No modification of the target website.

### Part C — CBOM and Vulnerability Analysis

Implemented according to the previous Copilot report:

- Internal versioned CBOM generation.
- Cryptographic evidence classification.
- Post-quantum risk analysis.
- Conventional TLS vulnerability analysis.
- Evidence-linked findings.
- Assessment report endpoint.
- Finding descriptions and recommendations.
- CycloneDX 1.6 compatibility as a design target, not yet officially schema-validated.

**Important distinction:**

Post-quantum risks and conventional vulnerabilities must remain separate.

Examples:
- RSA and ECC: assess their cryptographic roles and quantum exposure.
- AES: assess separately; do not automatically classify it as quantum-vulnerable.
- Certificate expiration and hostname mismatch: conventional TLS findings.

---

## 5. Reported Test Results

| Implementation | Reported result |
|---|---:|
| Foundation and IAM | 39 passed, 6 skipped |
| Website ownership | 51 + 12 passed |
| Assessment foundation and database integrity | 74 passed |
| TLS scanner | 130 passed |
| CBOM and vulnerability analysis | 143 passed |

These are results reported by the previous Copilot runs. The new Copilot must independently verify the current workspace before relying on them.

Disposable PostgreSQL and Redis resources were used for reported integration tests.

---

## 6. Database and Infrastructure Safety

Existing PostgreSQL database:

`pqc_guard`

Existing Docker volume:

`pqcguard_postgres-data`

Existing Compose services include:

- Backend
- Frontend
- Nginx
- PostgreSQL
- Redis

Existing database migrations reported:

- 0001 — IAM foundation
- 0002 — Website ownership
- 0003 — Cryptographic assessments
- 0004 — Assessment request integrity
- 0005 — Assessment database constraints
- 0006 — Assessment finding descriptions

Verify the exact revision identifiers and migration chain in the actual files.

### Critical rules

- Never delete the existing PostgreSQL volume.
- Never reset the existing database.
- Never run migrations against the existing application database without explicit approval.
- Use disposable test databases for integration tests.
- Do not expose PostgreSQL or Redis publicly.
- Do not expose secrets in logs or reports.
- Do not restart or redeploy existing services without approval.

---

## 7. Current Development Status

| Module | Status |
|---|---|
| Foundation | Implemented |
| Authentication and security | Implemented |
| Website ownership verification | Implemented |
| Part A: Assessment foundation | Implemented |
| Part B: TLS scanning | Implemented |
| Part C: CBOM and vulnerability analysis | Implemented |
| Part D: Durable assessment worker | Implemented in source; no assessment-worker container was present in the latest runtime inspection |
| Part E: Digital Twin foundation and fixed benchmark execution | Twin functionality is implemented; benchmark supervisor is not deployed in the demo |
| Part F: ML-KEM/ML-DSA benchmark simulation and impact reports | Implemented in source and smoke-tested in prior disposable runs; not available in the current demo |
| Part G: Owner-approved migration package | Implemented; provider-backed deployment is not configured |
| Part H: final UI/API integration and demo workflow | UI/API paths are integrated in source; full authenticated browser workflow is unverified |
| Production configuration backup, deployment, verification, rollback | Pending target/provider selection |

Do not apply migrations `0011_pqc_migration_simulations` or
`0012_pqc_migration_packages` to the application database without approved
deployment. Both migrations are additive and are tested against disposable
databases.

Part F adds fixed trusted benchmark profiles using `pqcrypto==1.0.0` for
ML-KEM (FIPS 203) and ML-DSA (FIPS 204), alongside classical asymmetric
baselines. The runner records actual operation measurements, recommendations,
comparisons, and impact reports. It does not execute customer code, prove
application compatibility, certify cryptographic implementations, or perform
production migration. The `pqcrypto` implementation is not formally
security-audited.

A successful API response for assessment creation does not mean the website has already been scanned.

---

## 8. Part G — Approved PQC Migration

The approved package-only scope is implemented:

- Owners can approve a bounded selection of supported recommendations from a
  completed or partial Part F simulation.
- The API revalidates the original requester, active account, and current
  verified website ownership.
- It persists a versioned package containing selected recommendation details,
  evidence/source references, simulation and Twin versions, and a canonical
  SHA-256 manifest.
- Identical concurrent submissions are idempotent, package retrieval is
  owner-only, and approval is audit logged.
- Migration `0012_pqc_migration_packages` is additive and tested through
  upgrade, downgrade, and re-upgrade using disposable databases.

This package is not an executable customer change set. Part E discards source
and configuration bytes, and no deployment target/provider or supported
configuration format exists in the repository. No production backup, file
patch, deployment, application verification, or automated rollback is
implemented. Package API responses report execution `not_configured`, backup
`not_created`, and rollback `unavailable`.

The remaining Part G work is to select a customer-controlled deployment
provider and supported configuration format, then implement and review its
backup/apply/verify/rollback integration. Do not guess a provider or execute a
customer deployment.

---

## 9. Part H — Final integration and demo readiness

The frontend source exposes the product workflow:

- Authenticated members can register a website, retrieve DNS TXT instructions,
  verify ownership, resend expired/failed challenges, create TLS assessments,
  observe persisted worker status, and view the authorized read-only report.
- CORS allows the assessment idempotency header used by the browser.
- The Twin dashboard creates a partial Twin from a completed assessment,
  displays components/dependencies and limitations, and accepts a bounded
  source/configuration archive only after explicit UI consent.
- Twin input upload now requires the
  `X-Source-Input-Authorization: confirmed` header in addition to the existing
  authenticated and CSRF-protected request. Input bytes are validated and
  discarded after parsing; source code remains unexecuted.
- The Twin dashboard displays persisted classical/PQC measurements,
  comparison/impact metadata, unavailable metrics, recommendations, and
  package identifier/version/digest/evidence references. It explicitly shows
  that packages do not deploy, back up, verify, or roll back customer changes.

These source integrations do not establish that the full workflow is deployed
or verified through an authenticated browser session. Benchmark and PQC
simulation completion currently require a supervisor that is not running in
the inspected deployment.

No schema migration was added for Part H. Existing PostgreSQL migrations remain
the schema source of truth. The Part H UI/API changes do not modify any
production data or start/restart application services.

### Demo and security boundaries

- Database bootstrap and migrations are documented only for a new, dedicated
  demo database. The bootstrap command is interactive and was not executed
  during Part H implementation.
- A manual assessment demo requires a publicly resolving domain controlled by
  the operator, a published DNS challenge, and a TLS service on port 443.
  Automated tests must not scan real external websites.
- The fixed benchmark runner executes trusted PQC Guard harnesses, not
  uploaded customer code. Do not run the current supervisor on the application
  or demo host: it has direct application-database access and a Docker socket
  mount. The selected separate sandbox VM/host architecture is not implemented.
- Moving the current supervisor as-is to another host is insufficient because
  it polls PostgreSQL directly. Safe remote execution needs an authenticated,
  narrowly scoped job/result interface, a sandbox-owned Docker daemon, pinned
  runner images, controlled egress, bounded outputs, and host-level resource
  controls. Until then, benchmark and PQC simulation execution are unavailable
  in the college demo.
- The API health check covers application, PostgreSQL, and Redis only. It has
  no assessment-worker heartbeat and cannot establish that queued assessment
  jobs are being processed.
- `pqcrypto` has not been formally security-audited. The CBOM has not been
  officially validated against CycloneDX schema. Benchmarks do not prove
  application compatibility or certify algorithms.
- Part G packages are immutable approval/evidence records only. Provider
  selection, production backup/deployment/verification/rollback, and
  production readiness remain out of scope.

### Part H historical validation record

The following results were recorded during the earlier Part H implementation;
they are not a current deployment or full-browser verification:

- `python -m compileall -q app tests` — passed.
- `python -m pytest -q --tb=short` — **250 passed, 0 failed, 0 skipped** using a
  disposable PostgreSQL database with a `_test` suffix and disposable Redis.
  `TEST_DOCKER_BENCHMARKS=1` was enabled; both restricted ML-KEM-512 and
  ML-DSA-44 runner smoke cases passed with the expected isolation assertions.
- `npm test -- --run` — **8 passed** across five frontend test files.
- `npm run build` — passed (`tsc -b` and Vite production build).
- Base and isolated-demo `docker compose config --quiet` — passed.
- `nginx -t` — passed in a disposable container with local upstream aliases.
- The disposable PostgreSQL and Redis containers were removed. The existing
  application containers were not restarted or rebuilt.

The backend integration tests use mocked DNS/TLS interactions except for
controlled in-container cryptographic benchmarks; no real website was scanned.

### Final demo-readiness verification

- The complete backend suite was rerun on disposable PostgreSQL and Redis:
  **250 passed, 0 failed, 0 skipped**. This included all migration tests and
  both actual restricted-runner smoke tests for ML-KEM-512 and ML-DSA-44.
- Python compilation passed. The frontend suite passed with **8 tests across
  five files**, and the production TypeScript/Vite build passed.
- Compose validation passed for both the existing defaults and an isolated
  `pqcguard-demo` configuration. The demo used proxy network
  `172.31.0.0/24`, Nginx `172.31.0.10`, trusted CIDR `172.31.0.10/32`, and a
  loopback-only `127.0.0.1:8090` host binding. PostgreSQL and Redis had no
  published host ports.
- The isolated demo UI returned HTTP 200, its API health endpoint returned
  `ok` for the application, PostgreSQL, and Redis, and browser automation
  confirmed the rendered sign-in and account-registration controls. An
  authenticated browser workflow was not completed; frontend component tests
  still use mocked API responses.
- No real external website was scanned. A controlled public domain is needed
  to manually demonstrate live DNS ownership verification and TLS assessment.
  Bootstrap credentials and demo account activation remain operator steps.
- A disposable bootstrap attempt was rejected during email validation before
  its database transaction; no administrator was created. Bootstrap was not
  run against the existing application database.
- The repository directory is not a Git repository, so tracked-secret/history
  checks could not be verified. `.env` files are excluded by `.gitignore`.
- The focused security review found no confirmed exploitable application
  vulnerability. At the time of this verification, the Compose Nginx port was
  published on all host interfaces over HTTP. The source-only loopback binding
  follow-up is recorded below. Other limitations: stateless copied JWTs remain
  usable until expiry after logout, and the benchmark supervisor has
  Docker-daemon authority while ordinary containers share the host kernel.
  This is not a formal independent audit or a production/multi-tenant sandbox.
- Only the isolated demo project and its disposable test resources were
  started; the existing application containers, PostgreSQL volume, and
  database were not restarted, rebuilt, migrated, or modified.

The demo startup documentation now uses a separate environment file,
Compose project, proxy subnet, static Nginx address, and PostgreSQL volume.
The approved package workflow remains non-deploying. No full authenticated UI
journey or production deployment is claimed.

### Source-only Nginx loopback binding follow-up

- Changed the Compose Nginx published port to long syntax with an explicit
  `host_ip: 127.0.0.1`; `NGINX_PORT` now supplies only the host port.
- Added a regression test that fails if the Nginx published port lacks the
  explicit loopback address.
- Updated the demo instructions to use `NGINX_PORT=8090` and clarified that
  this Compose source change does not alter already-running containers.
- Validation passed: Compose configuration resolved to
  `127.0.0.1:8080->80/tcp`; the focused regression test completed with **1
  passed**.
- No containers were restarted or recreated. No database or volume was
  modified. Applying the new binding to the existing stack requires explicit
  deployment approval.
- Benchmark supervisor configuration is unchanged; its Docker socket remains
  a documented host-daemon security limitation. Migration to the selected
  separately administered sandbox host/VM remains unimplemented.

### Current demo-readiness snapshot — read-only inspection

Inspection on 2026-12-17 found:

- The existing `pqcguard` Nginx, frontend, backend, PostgreSQL, and Redis
  containers were running and reported healthy. The existing
  `pqcguard_postgres-data` volume was present and was not changed.
- No assessment-worker or benchmark-supervisor container was present. The
  live health response reported the application, PostgreSQL, and Redis as
  healthy, but does not check worker availability. A healthy API response must
  not be presented as proof that an assessment will complete. The frontend
  now labels these checks as API/data status and states that worker
  availability is not checked; no backend health contract was changed.
- The current Nginx container still publishes `8080` on all host interfaces.
  Compose source binds Nginx to `127.0.0.1`; applying that setting to the
  existing container requires recreation and was not done.
- No `pqcguard-demo` containers, networks, or volumes were present; `.env.demo`
  was absent and port `8090` had no listener. The proposed demo subnet did not
  overlap the observed Docker networks or host routes at inspection time;
  repeat preflight checks immediately before deployment.
- Read-only Compose validation passed for the default source and an isolated
  demo overlay. Focused documentation/Compose tests passed (**5 tests**);
  frontend tests passed (**8 tests**) and the production build passed. No
  backend suite, Nginx syntax test, migration, bootstrap, real website scan,
  or authenticated browser journey was run during this inspection.
- The current application root returned HTTP 200 and `/api/v1/health`
  returned `ok`; browser navigation to the current root did not complete. The
  shared page at port `8090` was not backed by a current listener.

The README's college demo procedure requires a new project name, a unique
demo-only database, private secrets, project-scoped networks and volume, a
loopback-only Nginx port, and network/port conflict checks before any startup.
It starts only the demo database, Redis, backend, assessment worker, frontend,
and Nginx. It does not start the benchmark supervisor. Do not use the existing
`pqcguard` project, `.env`, database, or volume, and never use `down -v`.

## Part I — Local Lab Assessment

Source code now provides a separate administrator-only Local Lab Assessment
for one explicitly configured Docker service: OWASP Juice Shop. This feature
does not replace or weaken public website registration, DNS TXT ownership
verification, or public TLS assessment.

### Authorization and scope

- `POST /api/v1/local-lab/targets` accepts only `target_type=juice_shop`;
  extra fields such as arbitrary URLs are rejected. Registration requires an
  active administrator, CSRF validation, explicit authorization, rate
  limiting, and an audit event.
- `POST /api/v1/local-lab/targets/{target_id}/assessments` requires the
  registering administrator, a second explicit authorization, CSRF
  validation, Redis-backed rate limiting, and an audit event. Target and
  result retrieval is limited to that administrator.
- The scanner connects directly to the configured static IPv4 address on
  port 3000. It uses no DNS lookup or environment proxy, follows no redirects,
  performs one GET, has a maximum ten-second configured timeout, caps response
  headers at 64 KiB, and never reads the response body. Redirect `Location`
  values and response bodies are not stored.
- Results separately record HTTP connectivity, status, and selected
  security-header presence. They do not claim TLS, CBOM, vulnerability, or
  PQC results; TLS is reported as `not_assessed` and cryptographic inventory
  as `not_performed`. Results and status are persisted in
  `local_lab_assessments`, separate from `assessment_runs`.
- Compose adds an internal `local-lab-network` using default subnet
  `172.29.0.0/24`; Juice Shop must be manually attached at `172.29.0.10`.
  Only the backend joins this network in Compose. PostgreSQL, Redis, the
  assessment worker, and Nginx remain off it. Backend middleware rejects
  inbound requests sourced from the lab subnet. Juice Shop remains an
  independently managed container with its existing loopback-only host port;
  no Docker socket is mounted.

### Migration and deployment state

Migration `0014_local_lab_assessments` follows
`0013_administrator_recovery` and creates two new tables, foreign keys,
constraints, and indexes. It does not update existing users, websites, or
assessment rows. Its downgrade drops the local-lab tables and therefore
removes local-lab results; do not downgrade after assessments exist.

This is **source implementation only**. In the current task, no containers
were rebuilt, restarted, or recreated; the new Compose network was not
created, Juice Shop was not connected to it, and no database migration or
assessment was run. The previously recorded live database revision was
`0012_pqc_migration_packages` when checked read-only during this task.
Deployment would therefore apply `0013_administrator_recovery` and
`0014_local_lab_assessments`, not only `0014`. Both migrations create new
tables/indexes, and `0013` inserts its singleton row into its new table; no
existing user, website, or assessment rows are updated. Recheck the revision
and review both pending migrations before deployment.
README includes the separate-project demo setup commands. Do not execute them
against the existing `pqcguard` project without explicitly reviewing the
database, migration path, and container recreation plan.

The backend integration test uses actual authenticated FastAPI requests and a
test-only deterministic scanner result against a dedicated `_test` PostgreSQL
database. Unit tests cover the fixed destination, byte/time bounds, redirect
blocking, and rejection of metadata, public, loopback, and off-network target
addresses. The running Juice Shop connectivity and browser workflow remain
unverified until the network is deliberately configured and the affected
services are rebuilt.

### Part I validation record

- `python -m compileall -q app tests` — passed.
- `python -m pytest -q -rs --tb=short` — **274 passed, 2 skipped** using
  disposable PostgreSQL and Redis services. The two skipped cases are the
  restricted Docker benchmark smoke tests, which require explicitly enabling
  `TEST_DOCKER_BENCHMARKS=1`; they were not run.
- The authenticated Local Lab API/PostgreSQL test passed with signed admin
  and member sessions, CSRF, persisted target/result, rate-limit calls, audit
  events, rejected arbitrary URL input, rejected missing consent, and
  unchanged public ownership enforcement. A deterministic scanner result was
  test-only; the live Juice Shop was not scanned.
- Redis rate-limit integration test passed against disposable Redis.
- Frontend tests: **10 passed across 6 files**; `npm run build` passed,
  including the TypeScript check.
- `docker compose config --quiet` passed. `nginx -t` passed against the
  currently mounted configuration; Nginx configuration was not changed.
- The source and tests validate the isolated-network safeguards, but live
  backend-to-Juice-Shop connectivity and authenticated browser workflow remain
  pending deployment. No application containers were rebuilt/restarted, no
  migration was applied to the live database, and no existing database rows
  or PostgreSQL volume were modified.
- After the bounded-response failure-reporting update, a backend run without
  configured test PostgreSQL/Redis services reported **213 passed, 64
  skipped**; focused Local Lab, Compose, documentation, and migration tests
  reported **22 passed, 2 skipped**. Frontend tests reported **10 passed
  across 6 files**, the TypeScript/Vite build passed, and
  `docker compose config --quiet` passed. The PostgreSQL-backed Local Lab
  integration results above are from the preceding disposable-service run and
  were not rerun in this validation pass.

### Remaining project work

- Part G currently persists owner-approved evidence/recommendation packages
  and their manifest hashes.
- A provider-backed implementation remains future work: choose an authorized
  target and supported config format, then implement backup, exact patch
  generation, deployment, verification, rollback, and final reporting.
- Do not infer production compatibility from the benchmark profiles.

Never change the original production website during assessment or simulation.

---

## 10. Instructions for the New GitHub Copilot Account

You are continuing an existing project, not starting a new one.

Follow these rules:

1. Read this document completely.
2. Inspect the actual workspace before making changes.
3. Read the existing implementation and migration history.
4. Do not recreate already implemented modules.
5. Do not replace the existing architecture unnecessarily.
6. Do not introduce duplicate services or models.
7. Preserve existing security controls.
8. Avoid unnecessary dependencies.
9. Do not fabricate scan results or performance measurements.
10. Do not modify the production database or Docker volume.
11. Do not deploy or restart services without explicit approval.
12. Implement one bounded task at a time.
13. Run relevant unit, security, migration and integration tests.
14. Report every modified file and the exact validation results.
15. Stop and request approval before destructive or production-impacting actions.

### Current handoff

Part H UI/API integration and demo documentation are implemented and validated
as recorded above. Part I Local Lab Assessment is implemented in source but is
not deployed or live-verified. The next remaining project work is the
provider-backed deployment portion of Part G, but only after the customer-controlled target,
supported configuration format, credential boundary, backup method,
verification criteria, and rollback procedure have been explicitly selected
and security-reviewed. Do not infer a provider or claim that packages deploy.

---

## 11. Overall Product Vision

PQC Guard should ultimately provide this workflow:

**Website Registration → Ownership Verification → Cryptographic Assessment → CBOM Generation → Vulnerability Analysis → Digital Twin → PQC Migration Simulation → Owner Approval → Production Migration → Verification and Reporting**

The product's main innovation is combining cryptographic discovery, evidence-based PQC readiness assessment, focused Digital Twin simulation and controlled migration assistance in one platform.