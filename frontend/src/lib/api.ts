export type ComponentStatus = "ok" | "unavailable";
export type AccountRole = "member" | "administrator";
export type AccountStatus = "pending" | "active" | "suspended";

export interface HealthResponse {
  status: "ok" | "degraded";
  checks: {
    application: ComponentStatus;
    postgres: ComponentStatus;
    redis: ComponentStatus;
  };
}

export interface UserResponse {
  id: string;
  email: string;
  role: AccountRole;
  status: AccountStatus;
}

export interface WebsiteStatus {
  id: string;
  domain: string;
  status: "pending" | "verified" | "expired" | "failed";
  challenge_status: "pending" | "verified" | "expired" | "failed" | null;
  verification_expires_at: string | null;
  attempts: number;
  verified_at: string | null;
}

export interface WebsiteVerificationInstructions {
  website_id: string;
  domain: string;
  record_name: string;
  record_type: "TXT";
  record_value: string;
  expires_at: string;
}

export interface WebsiteVerificationResult {
  website_id: string;
  domain: string;
  status: "pending" | "verified" | "expired" | "failed";
  challenge_status: "pending" | "verified" | "expired" | "failed";
  verified: boolean;
  attempts: number;
  verified_at: string | null;
}

export interface AssessmentStatus {
  id: string;
  website_id: string;
  scope: "tls";
  status: "queued" | "running" | "completed" | "failed";
  cbom_schema_version: number;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  failure_code: string | null;
}

export interface LocalLabTarget {
  id: string;
  target_type: "juice_shop";
  label: string;
  created_at: string;
}

export interface LocalLabAssessmentResult {
  target_label: "OWASP Juice Shop";
  protocol: "http";
  connectivity: "reachable" | "unreachable";
  http_status_code: number | null;
  response_header_bytes_observed: number;
  response_body_read: false;
  redirect_observed: boolean;
  security_headers: Record<
    "content-security-policy" |
      "referrer-policy" |
      "x-content-type-options" |
      "x-frame-options",
    "present" | "missing" | "not_observed"
  >;
  tls_assessment: "not_assessed";
  cryptographic_inventory: "not_performed";
  pqc_compatibility: "not_assessed";
  limitations: string[];
}

export interface LocalLabAssessment {
  id: string;
  target_id: string;
  status: "running" | "completed" | "failed";
  result: LocalLabAssessmentResult | null;
  failure_code: string | null;
  started_at: string;
  completed_at: string | null;
  created_at: string;
}

export interface AssessmentFinding {
  id: string;
  code: string;
  category: "post_quantum_risk" | "conventional_vulnerability";
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: number;
  title: string;
  description: string;
  technical_rationale: string;
  recommendation: string;
  evidence: Array<{
    observation_id: string;
    observation_type: string;
    observed_at: string;
    source: string | null;
    evidence_sha256: string;
    verification_status: string;
  }>;
}

export interface AssessmentReport {
  summary: {
    assessment_id: string;
    status: "completed";
    scope: "tls";
    created_at: string;
    completed_at: string | null;
    observation_count: number;
    component_count: number;
    post_quantum_risk_count: number;
    conventional_finding_count: number;
  };
  cbom: {
    inventory_complete: false;
    components: Array<{
      bom_ref: string;
      name: string;
      algorithm: string | null;
      algorithm_family: string;
      cryptographic_role: string;
      public_key_algorithm: string | null;
      key_size_bits: number | null;
      signature_algorithm: string | null;
      tls_version: string | null;
      cipher_suite: string | null;
      confidence: number;
      verification_status: string;
      evidence: AssessmentFinding["evidence"];
    }>;
    tls_negotiations: Array<{
      attempted_tls_version: string | null;
      negotiated_tls_version: string | null;
      handshake_succeeded: boolean | null;
      failure_code: string | null;
    }>;
  };
  post_quantum_risks: AssessmentFinding[];
  conventional_findings: AssessmentFinding[];
  recommendations: string[];
  scope_limitations: string[];
}

export interface DigitalTwinListItem {
  id: string;
  assessment_id: string;
  status: "partial" | "ready" | "failed";
  version: number;
  component_count: number;
  created_at: string;
}

export interface DigitalTwinComponent {
  id: string;
  component_type: string;
  name: string;
  algorithm: string | null;
  algorithm_family: string | null;
  cryptographic_role: string | null;
  public_key_algorithm: string | null;
  signature_algorithm: string | null;
  verification_status: string;
  source_kind: string;
  source_ref: string;
}

export interface DigitalTwinResponse {
  id: string;
  assessment_id: string;
  status: "partial" | "ready" | "failed";
  version: number;
  created_at: string;
  inventory_complete: false;
  limitations: string[];
  components: DigitalTwinComponent[];
  dependencies: Array<{
    source_component_id: string;
    target_component_id: string;
    relationship_type: string;
  }>;
}

export interface BenchmarkProfile {
  id: string;
  version: string;
  name: string;
  algorithm: string;
  parameters: Record<string, unknown>;
  operations: Array<{ key: string; title: string }>;
  library_versions: Record<string, string>;
  warmup_iterations: number;
  samples_per_repetition: number;
  repetitions: number;
}

export interface BenchmarkMetrics {
  average_latency_ms: number | null;
  median_latency_ms: number | null;
  p95_latency_ms: number | null;
  operations_per_second: number | null;
  cpu_usage_percent: number | null;
  peak_memory_bytes: number | null;
  public_key_size_bytes: number | null;
  private_key_size_bytes: number | null;
  ciphertext_size_bytes: number | null;
  signature_size_bytes: number | null;
  successful_operations: number;
  failed_operations: number;
  failure_codes: string[];
  error_rate: number;
  sample_count: number;
  measurement_wall_seconds: number;
  cpu_time_seconds: number;
  unavailable_metrics: string[];
}

export interface PqcMigrationRecommendation {
  id: string;
  component_id: string | null;
  original_algorithm: string | null;
  original_role: string | null;
  proposed_algorithm: string | null;
  parameter_set: string | null;
  confidence: number;
  supported_by_evidence: boolean;
  evidence: Record<string, unknown>;
  compatibility_considerations: string[];
}

export interface PqcBenchmarkComparison {
  id: string;
  classical_execution_id: string;
  pqc_execution_id: string;
  comparison_kind: string;
  operation_key: string;
  classical_metrics: Record<string, unknown>;
  pqc_metrics: Record<string, unknown>;
  derived_metrics: Record<string, unknown>;
  environment_comparable: boolean;
  limitation: string | null;
}

export interface PqcImpactReport {
  report_version: string;
  findings: Record<string, unknown>;
  created_at: string;
}

export interface PqcMigrationPackageChange {
  recommendation_id: string;
  component_id: string;
  component_name: string;
  source_ref: string;
  original_algorithm: string | null;
  original_role: string;
  target_algorithm:
    | "ML-KEM-512"
    | "ML-KEM-768"
    | "ML-KEM-1024"
    | "ML-DSA-44"
    | "ML-DSA-65"
    | "ML-DSA-87";
  parameter_set: string;
  confidence: number;
  evidence: Record<string, unknown>;
  compatibility_considerations: string[];
}

export interface PqcMigrationPackage {
  id: string;
  twin_id: string;
  simulation_run_id: string;
  approved_by_user_id: string;
  source_twin_version: number;
  simulation_profile_version: string;
  package_version: string;
  approval_policy_version: string;
  change_set: PqcMigrationPackageChange[];
  evidence_snapshot: Record<string, unknown>;
  manifest_sha256: string;
  approved_at: string;
  execution_status: "not_configured";
  backup_status: "not_created";
  rollback_status: "unavailable";
}

export interface PqcSimulation {
  id: string;
  twin_id: string;
  source_twin_version: number;
  profile_version: string;
  status: "queued" | "running" | "completed" | "partial" | "failed";
  failure_code: string | null;
  environment: Record<string, unknown> | null;
  runner_image_digest: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  benchmark_executions: BenchmarkExecution[];
  recommendations: PqcMigrationRecommendation[];
  comparisons: PqcBenchmarkComparison[];
  impact_report: PqcImpactReport | null;
}

export interface BenchmarkMeasurement {
  id: string;
  component_id: string | null;
  operation_key: string;
  algorithm: string;
  parameters: Record<string, unknown>;
  metrics: BenchmarkMetrics;
  created_at: string;
}

export interface BenchmarkExecution {
  id: string;
  twin_id: string;
  profile_id: string;
  profile_version: string;
  status:
    | "queued"
    | "running"
    | "cancelling"
    | "completed"
    | "failed"
    | "cancelled";
  parameters: Record<string, unknown>;
  environment: Record<string, unknown> | null;
  runner_image_digest: string | null;
  attempt_count: number;
  failure_code: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  measurements: BenchmarkMeasurement[];
}

export interface AdminUserUpdate {
  role?: AccountRole;
  status?: AccountStatus;
}

export interface ValidationIssue {
  loc: Array<string | number>;
  type: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly validationIssues: ValidationIssue[];

  constructor(
    status: number,
    message: string,
    validationIssues: ValidationIssue[] = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.validationIssues = validationIssues;
  }
}

const apiBaseUrl = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";

function messageForStatus(status: number): string {
  if (status === 401) {
    return "We couldn't sign you in. Check your details; if your account request is pending, an administrator must approve it.";
  }
  if (status === 403) {
    return "This request isn't permitted. Refresh the security check and try again.";
  }
  if (status === 404) {
    return "This item is unavailable to your account. It may have been removed or access may have changed.";
  }
  if (status === 409) {
    return "This action conflicts with the current status. Refresh the page and try again.";
  }
  if (status === 422) {
    return "Review the highlighted fields and try again.";
  }
  if (status === 429) {
    return "Too many attempts. Wait a little and try again.";
  }
  if (status === 503) {
    return "A required service is temporarily unavailable. Please try again shortly.";
  }
  if (status === 413) {
    return "The selected archive exceeds the upload size limit.";
  }
  if (status === 415) {
    return "This file format is not supported.";
  }
  return "We couldn't complete that request. Please try again.";
}

function isValidationIssue(issue: unknown): issue is ValidationIssue {
  if (typeof issue !== "object" || issue === null) return false;
  const candidate = issue as Record<string, unknown>;
  return (
    typeof candidate.type === "string" &&
    Array.isArray(candidate.loc) &&
    candidate.loc.every(
      (part: unknown) => typeof part === "string" || typeof part === "number",
    )
  );
}

async function toApiError(response: Response): Promise<ApiError> {
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = undefined;
  }

  const validationIssues =
    response.status === 422 &&
    typeof payload === "object" &&
    payload !== null &&
    "detail" in payload &&
    Array.isArray(payload.detail)
      ? payload.detail.filter(isValidationIssue)
      : [];

  return new ApiError(
    response.status,
    messageForStatus(response.status),
    validationIssues,
  );
}

async function request<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(`${apiBaseUrl}${path}`, {
    ...options,
    credentials: "include",
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
    },
  });

  if (!response.ok) {
    throw await toApiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

async function fetchCsrfToken(): Promise<string> {
  const response = await fetch(`${apiBaseUrl}/auth/csrf`, {
    credentials: "include",
    cache: "no-store",
  });
  if (!response.ok) {
    throw await toApiError(response);
  }
  const payload = (await response.json()) as { csrf_token?: unknown };
  if (typeof payload.csrf_token !== "string" || payload.csrf_token.length === 0) {
    throw new ApiError(500, "The security token could not be retrieved.");
  }
  return payload.csrf_token;
}

async function mutate<T>(
  path: string,
  method: "POST" | "PATCH",
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<T> {
  const csrfToken = await fetchCsrfToken();
  return request<T>(path, {
    method,
    headers: { ...headers, "X-CSRF-Token": csrfToken },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

export async function fetchHealth(
  signal?: AbortSignal,
): Promise<HealthResponse> {
  const timeoutController = new AbortController();
  const timeoutId = window.setTimeout(() => timeoutController.abort(), 5_000);
  const abort = () => timeoutController.abort();
  signal?.addEventListener("abort", abort, { once: true });

  try {
    const response = await fetch(`${apiBaseUrl}/health`, {
      signal: timeoutController.signal,
      credentials: "include",
    });
    if (!response.ok && response.status !== 503) {
      throw new ApiError(
        response.status,
        "The service status is currently unavailable.",
      );
    }
    return (await response.json()) as HealthResponse;
  } finally {
    window.clearTimeout(timeoutId);
    signal?.removeEventListener("abort", abort);
  }
}

export async function registerAccount(
  email: string,
  password: string,
): Promise<{ detail: string }> {
  return mutate("/auth/register", "POST", { email, password });
}

export async function login(
  email: string,
  password: string,
): Promise<UserResponse> {
  return mutate("/auth/login", "POST", { email, password });
}

export async function fetchCurrentUser(
  signal?: AbortSignal,
): Promise<UserResponse> {
  return request("/auth/me", { signal });
}

export async function logout(): Promise<void> {
  await mutate<void>("/auth/logout", "POST");
}

export async function fetchWebsites(
  signal?: AbortSignal,
): Promise<WebsiteStatus[]> {
  return request("/websites", { signal });
}

export async function submitWebsite(url: string): Promise<WebsiteStatus> {
  return mutate("/websites", "POST", { url });
}

export async function fetchWebsiteVerificationInstructions(
  websiteId: string,
): Promise<WebsiteVerificationInstructions> {
  return request(
    `/websites/${encodeURIComponent(websiteId)}/verification-instructions`,
  );
}

export async function verifyWebsite(
  websiteId: string,
): Promise<WebsiteVerificationResult> {
  return mutate(
    `/websites/${encodeURIComponent(websiteId)}/verify`,
    "POST",
  );
}

export async function resendWebsiteVerificationChallenge(
  websiteId: string,
): Promise<WebsiteStatus> {
  return mutate(
    `/websites/${encodeURIComponent(websiteId)}/verification-challenge`,
    "POST",
  );
}

export async function fetchAssessments(
  signal?: AbortSignal,
): Promise<AssessmentStatus[]> {
  return request("/assessments", { signal });
}

export async function fetchLocalLabTargets(
  signal?: AbortSignal,
): Promise<LocalLabTarget[]> {
  return request("/local-lab/targets", { signal });
}

export async function registerLocalLabTarget(): Promise<LocalLabTarget> {
  return mutate("/local-lab/targets", "POST", {
    target_type: "juice_shop",
    authorization_confirmed: true,
  });
}

export async function fetchLocalLabAssessments(
  signal?: AbortSignal,
): Promise<LocalLabAssessment[]> {
  return request("/local-lab/assessments", { signal });
}

export async function createLocalLabAssessment(
  targetId: string,
): Promise<LocalLabAssessment> {
  return mutate(
    `/local-lab/targets/${encodeURIComponent(targetId)}/assessments`,
    "POST",
    { authorization_confirmed: true },
  );
}

export async function fetchLocalLabAssessment(
  assessmentId: string,
  signal?: AbortSignal,
): Promise<LocalLabAssessment> {
  return request(
    `/local-lab/assessments/${encodeURIComponent(assessmentId)}`,
    { signal },
  );
}

export async function createAssessment(
  websiteId: string,
  idempotencyKey: string,
): Promise<AssessmentStatus> {
  return mutate(
    "/assessments",
    "POST",
    {
      website_id: websiteId,
      scope: "tls",
      authorization_confirmed: true,
    },
    { "Idempotency-Key": idempotencyKey },
  );
}

export async function fetchAssessmentReport(
  assessmentId: string,
  signal?: AbortSignal,
): Promise<AssessmentReport> {
  return request(
    `/assessments/${encodeURIComponent(assessmentId)}/report`,
    { signal },
  );
}

export async function fetchAdminUsers(): Promise<UserResponse[]> {
  return request("/admin/users");
}

export async function updateAdminUser(
  userId: string,
  changes: AdminUserUpdate,
): Promise<UserResponse> {
  return mutate(
    `/admin/users/${encodeURIComponent(userId)}`,
    "PATCH",
    changes,
  );
}

export async function fetchDigitalTwins(
  signal?: AbortSignal,
): Promise<DigitalTwinListItem[]> {
  return request("/digital-twins", { signal });
}

export async function fetchDigitalTwin(
  twinId: string,
  signal?: AbortSignal,
): Promise<DigitalTwinResponse> {
  return request(`/digital-twins/${encodeURIComponent(twinId)}`, { signal });
}

export async function createDigitalTwin(
  assessmentId: string,
): Promise<DigitalTwinResponse> {
  return mutate(
    `/assessments/${encodeURIComponent(assessmentId)}/digital-twin`,
    "POST",
    { source_authorization_confirmed: true },
  );
}

export async function uploadDigitalTwinInput(
  twinId: string,
  archive: File,
  sourceInputAuthorizationConfirmed: boolean,
): Promise<DigitalTwinResponse> {
  if (!sourceInputAuthorizationConfirmed) {
    throw new ApiError(403, "Confirm source-input authorization before uploading.");
  }
  if (archive.size > 10 * 1024 * 1024) {
    throw new ApiError(413, "The selected archive exceeds the 10 MiB limit.");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.zip$/i.test(archive.name)) {
    throw new ApiError(422, "Choose a ZIP file with a supported filename.");
  }
  const csrfToken = await fetchCsrfToken();
  return request(
    `/digital-twins/${encodeURIComponent(twinId)}/inputs`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/zip",
        "X-Input-Filename": archive.name,
        "X-Source-Input-Authorization": "confirmed",
        "X-CSRF-Token": csrfToken,
      },
      body: archive,
    },
  );
}

export async function fetchBenchmarkProfiles(
  signal?: AbortSignal,
): Promise<BenchmarkProfile[]> {
  return request("/digital-twins/benchmark-profiles", { signal });
}

export async function fetchBenchmarkExecutions(
  twinId: string,
  signal?: AbortSignal,
): Promise<BenchmarkExecution[]> {
  return request(
    `/digital-twins/${encodeURIComponent(twinId)}/benchmark-executions`,
    { signal },
  );
}

export async function createBenchmarkExecution(
  twinId: string,
  profileId: string,
  componentIds: string[],
): Promise<BenchmarkExecution> {
  return mutate(
    `/digital-twins/${encodeURIComponent(twinId)}/benchmark-executions`,
    "POST",
    {
      profile_id: profileId,
      execution_authorization_confirmed: true,
      component_ids: componentIds,
    },
  );
}

export async function cancelBenchmarkExecution(
  twinId: string,
  executionId: string,
): Promise<BenchmarkExecution> {
  return mutate(
    `/digital-twins/${encodeURIComponent(twinId)}/benchmark-executions/${encodeURIComponent(executionId)}/cancel`,
    "POST",
  );
}

export async function fetchPqcSimulations(
  twinId: string,
  signal?: AbortSignal,
): Promise<PqcSimulation[]> {
  return request(
    `/digital-twins/${encodeURIComponent(twinId)}/pqc-simulations`,
    { signal },
  );
}

export async function createPqcSimulation(
  twinId: string,
): Promise<PqcSimulation> {
  return mutate(
    `/digital-twins/${encodeURIComponent(twinId)}/pqc-simulations`,
    "POST",
    { simulation_authorization_confirmed: true },
  );
}

export async function fetchPqcMigrationPackages(
  twinId: string,
  signal?: AbortSignal,
): Promise<PqcMigrationPackage[]> {
  return request(
    `/digital-twins/${encodeURIComponent(twinId)}/pqc-migration-packages`,
    { signal },
  );
}

export async function approvePqcMigrationPackage(
  twinId: string,
  simulationId: string,
  recommendationIds: string[],
): Promise<PqcMigrationPackage> {
  return mutate(
    `/digital-twins/${encodeURIComponent(twinId)}/pqc-simulations/${encodeURIComponent(simulationId)}/migration-packages`,
    "POST",
    {
      owner_approval_confirmed: true,
      recommendation_ids: recommendationIds,
    },
  );
}
