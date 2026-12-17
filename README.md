# PQC Guard

PQC Guard is a platform for post-quantum cryptography readiness assessment and
migration planning. The backend provides identity management, DNS-based website
ownership verification, a bounded TLS-only assessment engine, and
evidence-based cryptographic reporting. The authenticated frontend connects
website verification and assessment reporting to the Digital Twin workflow.
Digital Twin simulations execute only fixed, project-maintained cryptographic
benchmark harnesses. They do not execute customer source code or perform
production migration.

## Requirements

- Docker Engine and Docker Compose
- For local development outside containers: Python 3.13 and Node.js 22+

## Start the stack

1. Follow [College demonstration workflow](#college-demonstration-workflow)
   to create a dedicated environment file and Compose project. Do not reuse
   an existing deployment's `.env`, Compose project, database, network, or
   volume.
2. The backend does not create database tables automatically; initialize only
   the dedicated demo database with the documented migration command.
3. Open the loopback-only demo URL after the API and frontend become healthy.

The isolated demo endpoints are `http://localhost:8090/` and
`http://localhost:8090/api/v1/health`. The default Compose host port is 8080;
Nginx binds it to `127.0.0.1`. PostgreSQL and Redis are available only to
services on the internal Compose network and have no published host ports.

PostgreSQL data is persisted in the `postgres-data` volume. Redis persistence
is deliberately disabled: this phase uses Redis only as an ephemeral cache, so
no Redis data volume is configured. Do not put sensitive data or authorization
decisions in the cache.

Compose requires `POSTGRES_PASSWORD` to be set in the selected environment
file. Keep environment files private.

## Backend development

From `backend/`, create and activate a Python 3.13 virtual environment, install
`requirements-dev.txt` for development (or `requirements.txt` for runtime-only
dependencies), and run:

```powershell
uvicorn app.main:app --reload --no-proxy-headers
```

Set `POSTGRES_HOST`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and
`REDIS_URL` for local external services. Apply schema changes with Alembic;
the application does not create tables at startup. Do not use
`Base.metadata.create_all()` as a substitute for migrations.

Run backend tests from `backend/`:

```powershell
python -m pytest
```

## Identity and access management (backend phase)

Registration creates a pending member account. Login is allowed only after an
administrator activates the account. Registration always returns the same
generic `202` response for new and existing email addresses; login failures use
the same generic `401` response for unknown, pending, suspended, or invalid
credentials. Login and registration fail closed with `503` if Redis rate
limiting is unavailable.

The API issues a 15-minute JWT access cookie and does not issue refresh tokens.
Logout deletes the browser cookie only; because access tokens are stateless, a
copied token is **not revoked** and remains valid until expiry. Current account
status and role are checked in PostgreSQL on authenticated requests. Redis is
ephemeral and is deliberately not used as a token revocation store.

Before registration, login, logout, or another state-changing request, clients
must call `GET /api/v1/auth/csrf`, retain its CSRF cookie and response token,
and send that token in `X-CSRF-Token`. Mutations also require an exact trusted
`Origin`. `COOKIE_SECURE=false` keeps local HTTP development usable; production
requires `COOKIE_SECURE=true`, `HTTPS_REQUIRED=true`, HTTPS trusted origins,
strong `JWT_SECRET_KEY` and `CSRF_SECRET_KEY` values (at least 32 bytes), and
an `OWNERSHIP_VERIFICATION_KEY` of at least 32 bytes. Keep this key stable so
outstanding encrypted DNS challenges remain readable after restarts. The
current Compose Nginx endpoint is HTTP-only
and is for local development; production must terminate TLS at a trusted
HTTPS edge. Uvicorn proxy-header processing is disabled; the application only
uses `X-Forwarded-For` and `X-Forwarded-Proto` when the direct peer matches a
configured trusted proxy address. Compose places Nginx and FastAPI on a
dedicated `172.30.0.0/24` proxy network, assigns Nginx `172.30.0.10`, and
configures FastAPI to trust only `172.30.0.10/32`. PostgreSQL and Redis remain
only on the application network. For this direct-to-Nginx HTTP topology,
Nginx overwrites `X-Forwarded-For` with its observed client address and sets
`X-Forwarded-Proto` from its own transport scheme; it does not trust
client-supplied forwarded headers.

`TRUSTED_ORIGINS` is a comma-separated exact origin allowlist used for both
CSRF origin checks and credentialed CORS; wildcard origins are rejected.
Development secrets may be left blank in `.env` and are generated in memory
for that process. Set stable, secret values in the deployment environment for
production; never commit them.

## Website ownership verification

Authenticated users can submit a public HTTP/HTTPS website through
`POST /api/v1/websites`. PQC Guard normalizes the hostname and checks that all
resolved A/AAAA addresses are public. It does not fetch the submitted URL or
follow redirects. The user publishes the supplied TXT value at
`_pqcguard-verification.<domain>` and calls
`POST /api/v1/websites/{website_id}/verify`. The challenge expires after 30
minutes, accepts at most five incorrect checks, and can be resent; resending
invalidates the previous challenge. Verification instructions are available at
`GET /api/v1/websites/{website_id}/verification-instructions` and are returned
with `Cache-Control: no-store`.

Challenge digests are stored for comparison and challenge values are stored
only as AES-GCM ciphertext so instructions can be retrieved by the authorized
requester. The dedicated `OWNERSHIP_VERIFICATION_KEY` must be stable and secret
in every environment with pending challenges; production startup rejects a
missing or too-short value. Development generates a process-local fallback if
it is omitted, so outstanding challenge instructions cannot be decrypted
after a restart unless a stable key is configured.
Challenge submission and verification are rate-limited per authenticated user,
domain, and client IP through Redis. Domain transfer keeps the current owner
until the new requester proves DNS control with a new challenge. Failed or
expired transfer challenges do not remove existing verified ownership.

Verification performs DNS A/AAAA checks before challenge issuance and again
before TXT checks. No HTTP request is made, so redirect-based SSRF is not part
of this flow. The TLS assessment scanner separately validates DNS answers and
pins each TLS connection to a public address; a prior ownership verification
is not an SSRF safeguard for network access.

Migration `0002_website_ownership` only adds the `websites` and
`website_verification_challenges` tables, constraints, and indexes. It does not
alter or delete IAM records. Apply it only through the normal approved
deployment migration process.

## Cryptographic assessment API foundation

The initial assessment API foundation accepts TLS-only assessment requests for
the authenticated user's currently verified website. Requests require explicit
authorization confirmation, a valid `Idempotency-Key` header, are rate-limited,
audited, and persist as PostgreSQL-backed `queued` assessment records. Reusing a
key for the same requester and website returns the original request; reusing it
for another website returns a conflict. Assessment history is visible only to
the original requester, including after website ownership transfers. Completed
report retrieval additionally requires that the original requester still owns
the verified website. The API returns a queued request; the separate Part D
worker claims it from PostgreSQL, runs the TLS-only scanner, and persists
observations and findings transactionally. Source-code uploads and dependency
analysis are not part of TLS assessments.

The scanner resolves both A and AAAA records, rejects the complete result set
if any address is non-public or special-use, and pins TCP connections to the
validated IPs while retaining the canonical hostname for SNI and certificate
hostname verification. It uses port 443 only, sends no HTTP requests, and
applies bounded DNS, connection, handshake, concurrency, and total-scan limits.
It probes TLS 1.2 and 1.3 separately and records only negotiated facts; one
handshake's cipher suite is explicitly not an exhaustive server cipher
inventory. Certificate-chain evidence is limited to the peer-supplied chain.
If normal certificate verification fails, a second diagnostic handshake may
collect certificate facts without sending application data; those facts are
marked unverified and hostname matching is evaluated separately. Scanner
observations feed the authenticated
`GET /api/v1/assessments/{assessment_id}/report` endpoint after an assessment
has completed. Reports are available only to the original requester and keep
post-quantum risks separate from conventional TLS findings. The internal CBOM
schema is version 1 and designed for future CycloneDX compatibility; it has not
been validated against the official CycloneDX schema. Algorithm roles are only
classified when supported by observed certificate Key Usage or negotiated
cipher-suite evidence; otherwise the report marks the role as unknown. The
conventional policy flags observed expired/not-yet-valid certificates,
certificate verification or hostname failures, deprecated SHA-1/MD5 certificate
signatures, and selected weak negotiated cipher suites. It does not claim
general application vulnerability coverage or quantum safety.

The `assessment-worker` Compose service uses PostgreSQL as its durable job
store; Redis is not used for job delivery. Claims use short transactions,
`FOR UPDATE SKIP LOCKED`, expiring leases, and unique fencing tokens. Workers
heartbeat during scans, retry transient failures with bounded exponential
backoff, and revalidate the original requester's active status and current
verified ownership before persisting results. A lost or expired lease prevents
the old worker from changing job state or saving results. These controls provide
idempotent effects, not exactly-once execution. The worker joins only
`app-network`, has no published ports, and does not make HTTP requests to or
modify assessed websites.

Migration `0008_worker_retry_schedule` adds the retry timestamp, unique lease
token, and queue/lease indexes. Apply migrations only through the normal
approved deployment process before enabling the worker; the worker does not
run migrations. Report retrieval remains read-only: it assembles a CBOM from
persisted observations and returns only persisted findings and evidence links.

## Digital Twin foundation

The Digital Twin API creates a versioned, partial component inventory for an
authorized, completed TLS assessment:

- `POST /api/v1/assessments/{assessment_id}/digital-twin` requires a separate
  `source_authorization_confirmed: true` confirmation.
- `POST /api/v1/digital-twins/{twin_id}/inputs` accepts a bounded ZIP archive
  with `Content-Type: application/zip` and an `X-Input-Filename` basename.
- `GET /api/v1/digital-twins/{twin_id}` returns metadata, components, and
  evidence-backed dependency edges only to the original requester while they
  remain an active user and verified website owner.

The archive is inspected without extraction. Paths, file types, symlinks,
duplicate paths, entry count, expanded size, and compression ratio are checked.
Only supported source/configuration file types and dependency manifests are
accepted. The initial manifest readers record direct declarations from
`requirements.txt`, `pyproject.toml`, `package.json`, and `Cargo.toml`; a
declared package is not evidence that the application uses its cryptographic
functions. Uploaded bytes are discarded after parsing. Only bounded input
metadata, hashes, parsed dependency declarations, and the component graph are
persisted. Source files are never executed or installed.

TLS components link to the stored assessment observations and derived CBOM
references. Unsupported or incomplete application-level information remains
unknown; every Twin remains marked partial and the API reports that its
inventory is incomplete. This foundation does not execute simulations or
create a replica of the website.

Additive migration `0009_digital_twin_foundation` creates the Twin, input
metadata, component, and dependency tables. Apply it only through the normal
approved deployment migration process. Migration and PostgreSQL integration
tests must use disposable databases; never run them against the application
database.

### Controlled Digital Twin benchmark execution

The benchmark dashboard runs only fixed PQC Guard-owned cryptographic
harnesses. It does **not** execute source archives, install customer
dependencies, invoke customer commands, or simulate a complete application.
Source input bytes continue to be discarded after parsing.

The current versioned profiles use the maintained `cryptography==50.0.2`
library:

| Profile | Measured operations | Fixed parameters |
|---|---|---|
| `rsa-2048-v1` | RSA key generation and PKCS#1 v1.5 signing | RSA-2048, exponent 65537, SHA-256 |
| `ecdsa-p256-v1` | ECDSA signing and verification | NIST P-256 (`secp256r1`), SHA-256 |
| `ecdh-p256-v1` | ECDH key establishment, including ephemeral key generation | NIST P-256 |
| `aes-256-gcm-1k-v1` | AES-GCM encryption and decryption | AES-256, 12-byte nonce, 1 KiB payload |

The classical profiles use `cryptography==50.0.2`. The simulation also uses
`pqcrypto==1.0.0` for ML-KEM (FIPS 203) and ML-DSA (FIPS 204):

| Profile family | Measured operations | Fixed parameter sets |
|---|---|---|
| `ml-kem-{512,768,1024}-v1` | Key generation, encapsulation, decapsulation | ML-KEM-512/768/1024 |
| `ml-dsa-{44,65,87}-v1` | Key generation, signing, verification | ML-DSA-44/65/87 |

Each operation uses 2 warm-ups and 3 repetitions of 10 measured samples.
Profiles and parameters are fixed; API clients cannot submit custom commands,
environment variables, Docker options, or arbitrary workloads. RSA/ECDSA
signatures are verified, ECDH peers must derive the same secret, KEM
encapsulation and decapsulation must agree on the shared secret, ML-DSA
signatures are verified, and AES-GCM plaintext must round-trip. `pqcrypto`
provides real algorithm operations but its implementation is not formally
security-audited; benchmark results are not a security certification or
recommendation to deploy that library.

Measurements are actual runner measurements, not estimates:

- Per-operation average, median, and nearest-rank p95 latency use monotonic
  clock samples around the cryptographic call.
- Throughput is successful operations divided by the sum of successful
  operation latencies.
- CPU usage is process CPU time consumed inside measured operations divided by
  their summed wall latency. The methodology and sample counts are persisted.
- Peak memory is the runner process `ru_maxrss` high-water mark, including
  fixture setup and warm-ups. If the platform cannot collect it, the metric is
  `null` and listed as unavailable.
- Errors, successful/failed operation counts, error rate, runtime/library
  versions, OpenSSL version strings, cgroup limits, profile version, runner
  image ID, and timestamps are retained with the result.
- Key, ciphertext, and signature sizes are measured from produced byte strings
  or the algorithm library's declared fixed sizes. Missing metrics are
  persisted as unavailable, not inferred.

An authorized simulation queues the three classical asymmetric profiles and
the six ML-KEM/ML-DSA profiles. It persists evidence-backed migration
recommendations, per-operation comparisons, and a versioned impact report.
Percentage differences use `(PQC - classical) / classical * 100`; missing
measurements and zero classical denominators are unavailable. KEM round-trip
comparisons are explicitly marked as composite and not operation-for-operation
equivalents to RSA-OAEP or ECDH. AES and other symmetric algorithms are reported
as a separate assessment; they are not ML-KEM/ML-DSA replacements. Twin
evidence remains partial and is not proof of application compatibility.

API endpoints:

- `GET /api/v1/digital-twins` lists currently authorized Twins.
- `GET /api/v1/digital-twins/benchmark-profiles` lists the fixed profiles.
- `POST /api/v1/digital-twins/{twin_id}/benchmark-executions` queues a run
  after explicit per-run authorization.
- `GET /api/v1/digital-twins/{twin_id}/benchmark-executions` lists run history;
  `GET .../{execution_id}` returns status and persisted measurements.
- `GET .../{execution_id}/results` returns the persisted run result;
  `GET /api/v1/digital-twins/{twin_id}/components/{component_id}/benchmark-results`
  returns measurements linked to that component.
- `POST .../{execution_id}/cancel` cancels a queued or active execution.
- `POST /api/v1/digital-twins/{twin_id}/pqc-simulations` queues an explicitly
  authorized, fixed-profile comparison; `GET .../pqc-simulations` and
  `GET .../{simulation_id}` return persisted progress and results, with
  dedicated comparison, recommendation, and impact-report endpoints.

The API and supervisor recheck the original requester, active account, and
current verified website ownership. Unauthorized or cross-user retrieval
returns 404. Supervisor claims use PostgreSQL `FOR UPDATE SKIP LOCKED` and
unique lease tokens. Heartbeats, cancellation, failure, and result persistence
are fenced; authorization is revalidated in the result transaction. Results
are inserted only with a still-live lease. Benchmark rows are append-only in
the application API and request/completion/failure/cancellation events are
audited. The database is the durable queue; Redis is not used for job delivery.

Migration `0010_digital_twin_benchmarks` adds execution and measurement tables
after `0009_digital_twin_foundation`. It is additive and is **not applied
automatically** by the API or supervisor. Apply it only through the approved
migration process; tests use disposable PostgreSQL only.

#### Benchmark execution availability

The fixed benchmark profiles, supervisor implementation, and persisted result
models exist in source. The restricted runner has been exercised in prior
disposable test runs; that does not mean benchmark execution is deployed or
available in the college demo.

Do **not** start the current supervisor on the application or demo host. It
connects directly to the application database and mounts that host's Docker
socket, which grants host-daemon authority. Although the runner containers
themselves use `network=none`, non-root execution, a read-only filesystem,
dropped capabilities, resource limits, and bounded output, these controls do
not make the supervisor or ordinary Docker containers a complete isolation
boundary.

PQC benchmark and simulation completion is **not available in the demo**.
The selected future design is a separately administered sandbox VM/host, but
the current supervisor cannot simply be moved there: it depends on direct
database access and a local Docker daemon. A reviewed job/result interface,
restricted egress, pinned trusted runner images, host-level resource controls,
and bounded result transfer must be implemented first. Until then, do not
queue benchmark or PQC simulation work; it may remain queued, and migration
package creation depends on completed simulation results.

The dashboard creates Twins from eligible completed assessments, accepts
consented bounded ZIP inputs, and lists components and declared dependencies.
The dashboard source includes baseline and PQC simulation controls, but the
benchmark supervisor is not safely deployed in the college demo. Do not
submit those jobs there. A component reference associates a recommendation
with evidence in the Twin; it does not mean customer application code was
measured. Customer-code execution and production migration are not implemented.

Additive migration `0011_pqc_migration_simulations` creates the simulation,
recommendation, comparison, and impact-report tables and links child benchmark
executions to a simulation. It follows `0010_digital_twin_benchmarks` and is
not applied automatically. Apply it only through the approved deployment
migration process; migration tests must use disposable databases, never the
application database.

### Part G — owner-approved migration packages

Owners can review a completed or partial simulation and explicitly approve a
bounded selection of evidence-backed, component-linked ML-KEM/ML-DSA
recommendations. The API revalidates the original requester, active account,
and current verified website ownership; only supported algorithm/role pairs
are accepted. The package freezes the selected recommendation details,
evidence, source references, simulation/Twin versions, and a canonical
SHA-256 manifest. Identical concurrent approvals produce one persisted
package. Package creation is audited and package retrieval is limited to the
approving owner while current authorization remains valid.

Endpoints:

- `POST /api/v1/digital-twins/{twin_id}/pqc-simulations/{simulation_id}/migration-packages`
  requires `owner_approval_confirmed: true` and selected recommendation IDs.
- `GET /api/v1/digital-twins/{twin_id}/pqc-migration-packages` lists the
  current owner's packages.
- `GET /api/v1/digital-twins/{twin_id}/pqc-migration-packages/{package_id}`
  retrieves one authorized package.

**This is an approved recommendation package, not an executable change set.**
Uploaded source/configuration bytes were discarded by Part E, and the project
has no supported target configuration format or deployment provider. Therefore
the package does not create file patches, back up customer configuration,
deploy changes, verify a production application, or provide an automated
rollback. The API explicitly reports execution as `not_configured`, backup as
`not_created`, and rollback as `unavailable`. Do not interpret simulation
recommendations as application compatibility or deployment authorization.
Implementing actual deployment requires selection and security review of a
specific customer-controlled target/provider and supported configuration
format. No production deployment is performed by this workflow.

Additive migration `0012_pqc_migration_packages` follows
`0011_pqc_migration_simulations`. It adds owner-approved package snapshots,
manifest integrity, owner/simulation foreign keys, bounded JSON fields, and a
database trigger rejecting package updates. Packages are retained with their
Twin/simulation lifecycle and cascade when the owning Twin is removed. The
schema revision is not applied automatically. Migration
upgrade/downgrade/re-upgrade tests use disposable databases only.

## Part H — integrated workflow and demonstration

The authenticated frontend connects registration/login, website ownership
verification, TLS assessment requests and status, persisted assessment reports,
Digital Twin creation and authorized manifest upload, fixed classical/PQC
benchmarking, simulation impact reports, recommendations, and owner-approved
package creation. The overview presents Website Assessment, Digital Twin and
Migration Simulation, and Approved PQC Migration as three distinct modules.
Assessment status is polled from the API; reports are available only after
completion and current owner authorization.

Source ZIP uploads require a separate UI consent and the
`X-Source-Input-Authorization: confirmed` API header. The API also requires the
assessment `Idempotency-Key` header. Both are present in the CORS allowlist.
Uploaded archives are validated, parsed without extraction, and discarded
after metadata generation. Uploaded code is never executed.

#### Part I — administrator-only Local Lab Assessment

The source includes a separate Local Lab Assessment for the explicitly
configured OWASP Juice Shop Docker service. Only an authenticated
administrator can register the fixed `juice_shop` target or start an
assessment, and each action requires explicit authorization and is audited.
The API accepts no target URL. Public websites remain on the existing DNS TXT
ownership-verification and TLS-only path.

The local check makes one HTTP GET to the configured static service address
and port 3000, does not use DNS or environment proxies, does not follow
redirects, uses a five-second timeout and reads response headers up to 64 KiB;
the response body is never read. It records connectivity, HTTP status, and
presence of selected HTTP security headers.
HTTP results do not imply TLS success: TLS, cryptographic inventory,
vulnerability scanning, and PQC compatibility are explicitly reported as not
assessed/performed. Assessment responses and results are persisted separately
from public TLS assessment records.

Compose defines an internal `local-lab-network` used only by the backend;
PostgreSQL and Redis stay on `app-network`, and Juice Shop is not added as a
Compose service or given Docker-socket access. The running Juice Shop
container must be attached explicitly with static address `172.29.0.10` on
the dedicated lab network subnet `172.29.0.0/24`. The backend blocks
incoming HTTP requests from that lab subnet, so the vulnerable lab target
cannot initiate requests to FastAPI through the shared network.

This feature is implemented in source but is **not deployed to the currently
running containers**. Migration `0014_local_lab_assessments` is additive and
creates only the two local-lab tables and their indexes; it does not alter
existing website, user, or assessment rows. Applying it still requires the
normal approved migration process. Do not apply a downgrade after local
assessment data has been created.

Latest source validation after the bounded-response failure-reporting update:
the complete backend suite without configured test PostgreSQL/Redis services
reported **213 passed, 64 skipped**; focused Local Lab, Compose, documentation,
and migration tests reported **22 passed, 2 skipped**. The frontend suite
reported **10 passed across 6 files**, and the TypeScript/Vite production
build and `docker compose config --quiet` passed. The PostgreSQL-backed Local
Lab integration results below are from the preceding disposable-service run;
they were not rerun in this validation pass.

#### Existing-stack deployment commands (not executed)

The read-only migration check for the current application database returned
`0012_pqc_migration_packages`. The new source chain would therefore apply
`0013_administrator_recovery` and `0014_local_lab_assessments`; these create
new tables and a singleton state row and do not update existing user, website,
or assessment rows. Review that exact migration path and obtain approval
before applying it. These commands target the existing Compose project's
database and are **not safe to run against a different `.env` or project**.

After approval, run from the repository root. This sequence rebuilds and
recreates only `backend` and `frontend`; it does not restart Nginx, PostgreSQL,
Redis, or the assessment worker:

```powershell
docker compose config --quiet
docker compose build backend frontend
docker compose run --rm --no-deps backend alembic current
docker compose run --rm --no-deps backend alembic upgrade head
docker compose up -d --no-deps backend frontend
docker network connect --ip 172.29.0.10 --alias juice-shop pqcguard_local-lab-network juice-shop
docker compose exec backend python -c "import socket; connection=socket.create_connection(('172.29.0.10',3000),timeout=2); print('Juice Shop TCP connection succeeded'); connection.close()"
```

Stop if the `alembic current` result differs from the reviewed `0012` state,
if the target network or address already exists unexpectedly, or if any
command fails. Before connecting Juice Shop, confirm port 3000 remains
loopback-bound and inspect that the internal lab network contains no
PostgreSQL or Redis container. The final TCP check is only a network-path
check; verify the persisted HTTP result through the administrator UI. Do not
use `down`, `down -v`, or run migrations against a separate or production
database.

### College demonstration workflow

#### Before startup

- Use a **new, dedicated demonstration environment and database**. Do not
  point these steps at an existing application database or reuse a production
  `.env`. Never delete or recreate a PostgreSQL volume to prepare a demo.
- Copy `.env.example` to `.env.demo`; do not overwrite or read an existing
  `.env`. Set a unique strong `POSTGRES_PASSWORD`, `JWT_SECRET_KEY`,
  `CSRF_SECRET_KEY`, and `OWNERSHIP_VERIFICATION_KEY`. Set `POSTGRES_DB` to a
  distinct demo-only database name (`pqcguard_demo`, not the existing
  `pqc_guard`). Keep `.env.demo` private; never print or paste its secret
  values into a terminal transcript. Production requires stable
  secret keys, HTTPS, secure cookies, and exact trusted origins; local defaults
  are not production settings.
- Use a unique Compose project name. The examples below use `pqcguard-demo`;
  if any matching containers, networks, or volumes exist, choose another name
  and use it consistently. Compose scopes generated container, network, and
  `postgres-data` volume names to that project. Do not set `container_name`,
  external network names, or an external volume name.
- Use a domain you control that resolves publicly and has a TLS service on
  port 443. The scanner rejects private/special-use IP addresses and sends no
  HTTP requests. Do not scan a third party's website.
- Before startup, verify that the chosen proxy and local-lab subnets are absent
  from `docker network ls` / `docker network inspect` and do not overlap host
  routes. At the last inspection, the existing networks included
  `172.17.0.0/16`, `172.18.0.0/16`, and `172.30.0.0/24`; `172.31.0.0/24` and
  `172.28.0.0/24` had no observed Docker-network or enclosing host-route
  conflict. Recheck both immediately before deployment. The intended demo values are
  `PROXY_NETWORK_SUBNET=172.31.0.0/24`,
  `NGINX_PROXY_IPV4_ADDRESS=172.31.0.10`, and
  `TRUSTED_PROXY_CIDRS=172.31.0.10/32`, plus
  `LOCAL_LAB_NETWORK_SUBNET=172.28.0.0/24` and
  `LOCAL_LAB_JUICE_SHOP_ADDRESS=172.28.0.10`. Never trust the whole proxy
  subnet. Stop if either subnet conflicts; do not silently select a
  replacement.
- Set `NGINX_PORT=8090` and
  `TRUSTED_ORIGINS=http://localhost:8090,http://127.0.0.1:8090`. Compose binds
  that host port only to `127.0.0.1`; `NGINX_PORT` is a port number, not an IP
  mapping. PostgreSQL and Redis must remain unpublished and attached only to
  the project-scoped application network.

Before creating resources, run these checks from the repository root. Any
existing matching project resources or a listener on the selected port means
stop and choose a different project/port. Inspect the network subnets and host
routes to ensure the selected proxy subnet remains unused:

```powershell
$project = "pqcguard-demo"
docker ps -a --filter "name=$project" --format '{{.Names}}|{{.Status}}|{{.Ports}}'
docker volume ls --filter "name=$project" --format '{{.Name}}'
docker network ls --filter "name=$project" --format '{{.Name}}'
Get-NetTCPConnection -State Listen -LocalPort 8090 -ErrorAction SilentlyContinue
$networkIds = docker network ls -q
docker network inspect $networkIds --format '{{.Name}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}'
Get-NetRoute -AddressFamily IPv4 | Select-Object -ExpandProperty DestinationPrefix
```

Only continue when the resource, port, and subnet checks show no conflicts.
If the proxy subnet conflicts, stop and request a reviewed replacement; do not
silently pick another subnet. The expected generated names are
`pqcguard-demo_app-network`, `pqcguard-demo_proxy-network`,
`pqcguard-demo_local-lab-network`, and `pqcguard-demo_postgres-data`;
containers are also project-prefixed. The
database name in the demo PostgreSQL container is distinct from the existing
application database.

Create the private environment file only if it does not already exist. Run all
following PowerShell blocks in the same session so `$project` remains set. Edit
the environment file locally; do not display or paste secret values:

```powershell
if (Test-Path .env.demo) { throw ".env.demo already exists; preserve it." }
Copy-Item .env.example .env.demo
code .env.demo
```

In `.env.demo`, configure the unique database name above, demo-only secrets,
the loopback host port, matching trusted origins, and verified non-overlapping
proxy/lab subnets. Use a static Nginx address and exact `/32` trusted-proxy
CIDR. For an isolated demo alongside the existing application, set the local
lab subnet/address to `172.28.0.0/24` and `172.28.0.10`; do not reuse the
existing application's `172.29.0.0/24`. Keep the environment file out of
source control.

#### Start and initialize a fresh demo stack

Run from the repository root, only after confirming that the Compose project
targets the dedicated demo database:

```powershell
docker compose --project-name $project --env-file .env.demo config --quiet
docker compose --project-name $project --env-file .env.demo build backend frontend
docker compose --project-name $project --env-file .env.demo up -d postgres redis
docker compose --project-name $project --env-file .env.demo run --rm --no-deps backend alembic upgrade head
docker compose --project-name $project --env-file .env.demo run --rm --no-deps backend python -m scripts.bootstrap_admin
docker compose --project-name $project --env-file .env.demo up -d backend assessment-worker frontend nginx
```

The bootstrap command prompts interactively for the first administrator's
email and password; do not put credentials in command arguments or logs. It is
one-time per database. Do not run it against an existing application database.
The migration command is only for the dedicated demo database and must not be
copied into a production environment without the approved migration process.
The backend does not create schema on startup.
These commands must use only `.env.demo` and the unique project name above;
never use the existing `pqcguard` project, its environment file, database, or
volume. Do not use `down -v`.

#### Attach the authorized Juice Shop target

Confirm the named Juice Shop container exists and that the project-created
lab network is present. Inspect its attached containers before connecting the
target; the network must contain no PostgreSQL or Redis service:

```powershell
$localLabNetwork = "${project}_local-lab-network"
docker network inspect $localLabNetwork --format '{{.Name}} {{range .Containers}}{{.Name}} {{end}}'
docker inspect juice-shop --format '{{.Name}} {{json .HostConfig.PortBindings}}'
```

Only if Juice Shop is not already attached and port 3000 remains bound to
`127.0.0.1`, connect the existing container to the internal lab network. This
does not recreate Juice Shop or change its host port binding:

```powershell
docker network connect --ip 172.28.0.10 --alias juice-shop $localLabNetwork juice-shop
docker compose --project-name $project --env-file .env.demo exec backend python -c "import urllib.request; print(urllib.request.urlopen('http://172.28.0.10:3000/', timeout=2).status)"
```

If the static address conflicts or the network contains an unexpected
container, stop and investigate rather than changing the subnet or attaching
more services. A recreated Juice Shop container must be reattached using the
same reviewed address. The backend-to-target request is one bounded,
unauthenticated HTTP GET; no Docker socket or arbitrary URL input is used.

Open `http://localhost:8090`. Register a demo member account, sign in as the
bootstrapped administrator, activate the pending member in **Accounts**, then
sign out and sign in as that member. The demo uses its own
`pqcguard-demo_postgres-data` volume; it does not point to the existing
`pqcguard_postgres-data` volume. Stopping this project does not delete its
volume:

```powershell
docker compose --project-name $project --env-file .env.demo down
```

This stops only the named demo project and preserves its demo volume.

#### Demonstrate the workflow

1. In **Websites & assessments**, submit the controlled demo domain.
2. Display the one-time TXT instructions, publish the exact record at the
   indicated DNS name, wait for propagation, and select **Check DNS record**.
   A pending, expired, or failed challenge does not authorize an assessment.
3. After verification, confirm the authorization checkbox and start a TLS
   assessment. Observe the persisted queued/running/completed/failed status.
   When completed, open the report and review the CBOM, separate post-quantum
   and conventional findings, evidence, and scope limitations.
4. As an administrator, use **Local Lab Assessment** to register the
   configured Juice Shop target, confirm authorization, and start its bounded
   HTTP check. Show the separate `LOCAL LAB` label, persisted result, and
   explicit statement that TLS and cryptographic/PQC checks were not
   performed.
5. In **Digital Twins**, create a Twin from a completed assessment. Optionally
   upload an authorized supported ZIP input after confirming the consent
   checkbox. Never include secrets, keys, or credentials.
6. Do **not** start a baseline benchmark or PQC simulation in this demo. The
   supervisor is intentionally not deployed; those requests cannot be
   completed safely by the current demo architecture.
7. Migration package creation depends on persisted completed simulation
   results, so it is also unavailable in this demo. Packages, when produced in
   a separately approved environment, are approval/evidence records only:
   `not_configured`, `not_created`, and `unavailable` mean there is no
   deployment, backup, or rollback capability.

#### Demo checklist and interpretation

- [ ] Use only a dedicated demo database and a domain under your control.
- [ ] Bootstrap the administrator interactively and activate the demo member.
- [ ] Verify ownership with DNS before starting an assessment.
- [ ] Confirm an assessment advances through persisted statuses and show its
  evidence-backed report. The API health endpoint does not check worker
  availability.
- [ ] Explain that URL-based TLS evidence is partial, not an application-wide
  scan or proof of quantum safety.
- [ ] Create a Twin and show its incomplete-inventory limitations and
  evidence-linked components/dependencies.
- [ ] Explain that PQC benchmark/simulation execution is not available in this
  demo pending the separately isolated VM/host architecture.
- [ ] Explain that `pqcrypto` is not formally security-audited and benchmark
  data is not a security certification or compatibility guarantee.
- [ ] Do not claim that migration packages deploy changes to a website.
- [ ] Do not use hardcoded findings, fake benchmark measurements, or test data
  as customer assessment results.

No controlled assessment fixture is inserted into the application. Automated
TLS tests mock scanner/network interactions; any manual demo scan must target
the operator-controlled domain. Benchmark execution is intentionally excluded
from this demo until the separate sandbox host/VM path is implemented. Other
limitations include the shared-kernel/Docker-daemon trust model of the current
supervisor implementation, the unaudited PQC library, no official CycloneDX
schema validation, and no provider-backed migration, backup, production
verification, or rollback.

#### Part H historical validation record

These are results from earlier implementation/test runs, not proof that the
current running deployment has completed the workflow.

- Backend compilation: `python -m compileall -q app tests` — passed.
- Complete backend suite: `python -m pytest -q --tb=short` — **250 passed,
  0 failed, 0 skipped**. `TEST_DATABASE_URL` pointed to a dedicated disposable
  PostgreSQL database ending in `_test`; `TEST_REDIS_URL` pointed to a
  disposable Redis instance. No live application database was used.
- The complete backend run set `TEST_DOCKER_BENCHMARKS=1`. Both restricted
  runner smoke cases (ML-KEM-512 and ML-DSA-44) passed, verifying actual
  operations in `network=none` containers with no published ports or mounts,
  non-root UID, read-only root filesystem, and 30 successful samples per
  operation.
- Frontend: `npm test -- --run` — **8 passed**; `npm run build` — passed
  (TypeScript check and Vite production build).
- Compose: default configuration and isolated `pqcguard-demo` configuration
  both passed `docker compose config --quiet`.
- Nginx: `nginx -t` passed in a disposable container with local upstream
  aliases.
- Disposable PostgreSQL and Redis containers were removed after the run. No
  existing application containers were restarted or rebuilt. A separate
  `pqcguard-demo` stack was started for UI smoke verification and removed
  afterward; its database used a separate volume and subnet.

**Final verification distinction:** Automated backend/API tests cover
registration, verification, assessment/report persistence, Twin intake,
simulation, migration-package authorization, ownership changes, and actual
restricted cryptographic operations. Frontend component tests use mocked API
responses. Browser automation reached the isolated application's sign-in
screen and confirmed the live API health endpoint; an authenticated browser
journey was not completed. No owner-controlled domain was available, so no
external DNS challenge or TLS assessment was run.

### Source-only Nginx loopback binding follow-up

- The Compose source now explicitly binds the published Nginx HTTP port to
  `127.0.0.1`. `NGINX_PORT` is the port number only.
- Validation: `docker compose config --quiet` passed; the resolved mapping was
  `127.0.0.1:8080->80/tcp`. The focused regression test passed (**1 passed**).
- No containers were restarted or recreated, and no database or volume was
  modified. An already-running stack retains its existing host binding until
  its owner explicitly approves recreation with the updated Compose file.
- The benchmark supervisor is unchanged; moving execution to the selected
  separately administered sandbox host/VM remains unimplemented, so its
  Docker-socket authority is still a limitation.

### Current deployment snapshot — read-only inspection (2026-12-17)

- The existing `pqcguard` Nginx, frontend, backend, PostgreSQL, and Redis
  containers were running and reported healthy. The existing
  `pqcguard_postgres-data` volume was left untouched.
- No assessment-worker or benchmark-supervisor container was present. The
  health endpoint reports only application, PostgreSQL, and Redis status; it
  does not verify assessment-worker availability. The dashboard now labels
  this as API/data status and states that worker availability is not checked;
  a healthy response still does not prove queued assessments will complete.
- The running Nginx container still publishes `8080` on all host interfaces.
  Compose source binds Nginx to `127.0.0.1`; applying it to the existing
  container requires an approved recreation. No recreation was performed.
- No `pqcguard-demo` resources or `.env.demo` file were present. Port `8090`
  had no listener. The proposed demo subnet did not overlap observed Docker
  networks or host routes at inspection time; preflight must be repeated
  immediately before any deployment.
- Read-only Compose validation passed for the source and an isolated demo
  overlay. Focused documentation/Compose tests passed (**5 tests**); frontend
  tests passed (**8 tests**) and the production build passed. The current app
  root returned HTTP 200 and `/api/v1/health` returned `ok`; a
  browser-authenticated workflow was not verified. The shared browser tab at
  port `8090` had no current listener.
- No migration, bootstrap, user creation, external scan, benchmark execution,
  or container lifecycle action was performed during this inspection.

A disposable bootstrap attempt was rejected during email validation before
its database transaction; no administrator was created. Bootstrap was not run
against the existing application database.

**Security review:** No confirmed exploitable application vulnerability was
found in the reviewed paths. The Compose source now binds the HTTP-only Nginx
port to `127.0.0.1`; this is a source-only change and does not change containers
that were already running. The existing stack must not be considered loopback
bound until an explicitly approved recreation applies the updated Compose
configuration. Logout deletes the cookie but does not revoke a copied JWT
before expiry, and the benchmark supervisor's Docker socket grants host-daemon
authority while containers share the host kernel. These controls do not
establish production or multi-tenant sandbox readiness.

**Readiness:** The source integrates the major workflow, but complete
authenticated UI-to-backend demonstration remains pending a controlled domain
and owner bootstrap. Security controls received a focused review, not a formal
independent audit. PQC Guard is **not production ready** for customer-code
execution or production migration.

The additive migrations `0003_cryptographic_assessments`,
`0004_assessment_integrity`, and `0005_assessment_db_constraints` add assessment
runs, observations, findings, finding-evidence links, per-requester idempotency,
and evidence digests. Evidence is validated through the ORM and constrained in
PostgreSQL by JSON shape, size, nesting depth, and digest/hash format. A
downgrade to revision 0003 temporarily archives idempotency hashes so a later
upgrade can restore them. Migration `0006_finding_descriptions`
separates a finding's summary description from its technical rationale and
backfills existing findings from their rationale. Apply migrations only through
the normal approved deployment process. Migration `0007_finding_integrity`
enforces unique finding codes per assessment and rejects blank descriptions;
existing blank descriptions are filled from their nonblank finding title, and
the migration fails rather than discarding duplicate findings or rows without a
usable title. Assessment reports must distinguish observed facts from
post-quantum risk assessments and conventional vulnerability findings.

After applying migrations, create the initial administrator explicitly from
`backend/` with `python -m scripts.bootstrap_admin`. The command prompts for
the email and password. It locks the singleton bootstrap row and administrator
role row, verifies both the consumed flag and the existence of any administrator
in the same transaction, and writes its audit record atomically. Registration
cannot create administrators. Admin role/status changes and audit events are
also committed in one transaction; the final active administrator cannot be
removed.

#### Controlled administrator recovery

Source code includes a one-time **local CLI** recovery path for an already
registered pending member when an active administrator cannot sign in. It does
not add a public recovery endpoint, does not create a user, and refuses recovery
unless an active administrator already exists. The exact target account must be
confirmed interactively; the existing administrator is preserved.

The command is disabled unless `ADMIN_RECOVERY_SECRET` is provisioned out of
band through the deployment secret manager (at least 32 bytes). Do not commit
it, put it in command arguments, or print it to logs. Recovery attempts are
rate-limited through Redis and fail closed if Redis is unavailable. A database
singleton and transaction make successful recovery single-use; the role
change, consumed state, and audit event commit atomically.

This is **not deployed or enabled in the currently running application**.
Enabling it requires an approved deployment of the additive migration and
configuration. On an explicitly selected environment, run the command only
from `backend/` in its trusted backend environment:

```powershell
python -m scripts.recover_administrator
```

The command prompts for the target email, recovery credential, and a typed
confirmation phrase. After successful recovery, remove/rotate the configured
credential. Do not run it against an existing application database without
explicit approval, and do not use it as a substitute for the first-admin
bootstrap workflow.

PostgreSQL-specific migration and concurrency tests require a **dedicated**
database named with a `_test` suffix, set as `TEST_DATABASE_URL`. Migration
upgrade/downgrade verification changes only that database; it never deletes or
recreates the existing `postgres-data` volume. PostgreSQL integration tests
skip when `TEST_DATABASE_URL` is unset. Redis integration tests use
`TEST_REDIS_URL` when provided.

## Frontend development

From `frontend/`, run `npm ci` and then `npm run dev`. The Vite development
server proxies `/api` requests to `http://localhost:8000`. For the complete
service stack, use Docker Compose and access the app through Nginx.

## Architecture

- `backend/app/api`: HTTP routes and request dependencies
- `backend/app/services`: assessment scanning, CBOM generation, vulnerability
  classification, reporting, health, Redis connection management, and cache
- `backend/app/services/digital_twin`: bounded source/configuration intake and
  evidence-backed Twin component mapping
- `backend/app/workers`: PostgreSQL-backed assessment job claiming and execution
- `backend/app/core`: environment configuration, logging, and database engine
- `backend/alembic`: database migration configuration
- `frontend`: React, TypeScript, Vite, and Tailwind CSS application
- `infrastructure/nginx`: external reverse proxy for the frontend and API

The PostgreSQL and Redis services are not exposed on host ports. Only Nginx
publishes a host port (`NGINX_PORT`, default `8080`), explicitly bound to
`127.0.0.1`. `NGINX_PORT` is a port number, not a host/IP mapping.

## Dependency reproducibility

For container builds, install the backend from `requirements.lock.txt`. Refresh
the lock with the approved Python 3.13 environment only when dependencies are
intentionally upgraded. Frontend installs continue to use the committed
`package-lock.json` with `npm ci`.

## PostgreSQL password rotation

Changing `POSTGRES_PASSWORD` in `.env` does not update the password of an
existing PostgreSQL data directory. To rotate it:

1. Stop the stack.
2. Take an approved logical database backup.
3. Use PostgreSQL's interactive password-change procedure for the application
   role; do not put the password in a command argument or shell history.
4. Update `POSTGRES_PASSWORD` in the deployment environment in a coordinated
   maintenance window.

Do not delete or replace the `postgres-data` volume during password rotation.
Keep database dumps and `.env` files outside source control.

## Development data reset

Resetting database data is destructive and is not required for setup or
demonstration. Do not delete or recreate the PostgreSQL volume as a routine
troubleshooting step. If a reset is ever required, stop and obtain explicit
approval, verify the target and backup, and use a separately documented
disposable development environment. Redis data is deliberately not persisted.
