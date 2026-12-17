import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ApiError,
  approvePqcMigrationPackage,
  cancelBenchmarkExecution,
  createDigitalTwin,
  createBenchmarkExecution,
  createPqcSimulation,
  fetchBenchmarkExecutions,
  fetchBenchmarkProfiles,
  fetchAssessments,
  fetchPqcSimulations,
  fetchPqcMigrationPackages,
  fetchDigitalTwin,
  fetchDigitalTwins,
  uploadDigitalTwinInput,
  type AssessmentStatus,
  type BenchmarkExecution,
  type BenchmarkProfile,
  type DigitalTwinComponent,
  type DigitalTwinListItem,
  type DigitalTwinResponse,
  type PqcSimulation,
  type PqcMigrationPackage,
} from "../lib/api";

interface DigitalTwinDashboardProps {
  onSessionExpired: () => void;
}

function isActive(status: BenchmarkExecution["status"]): boolean {
  return status === "queued" || status === "running" || status === "cancelling";
}

function isSimulationActive(status: PqcSimulation["status"]): boolean {
  return status === "queued" || status === "running";
}

function componentMatches(
  profile: BenchmarkProfile,
  component: DigitalTwinComponent,
): boolean {
  const terms =
    profile.algorithm === "RSA"
      ? ["rsa"]
      : profile.algorithm === "ECDSA"
        ? ["ecdsa", "secp256r1", "prime256v1"]
        : profile.algorithm === "ECDH"
          ? ["ecdh", "secp256r1", "prime256v1"]
          : ["aes", "gcm"];
  const values = [
    component.algorithm,
    component.algorithm_family,
    component.cryptographic_role,
    component.public_key_algorithm,
    component.signature_algorithm,
  ];
  return values.some((value) =>
    value
      ? terms.some((term) => value.toLocaleLowerCase().includes(term))
      : false,
  );
}

function formatNumber(value: number | null, digits = 3): string {
  return value === null ? "Unavailable" : value.toFixed(digits);
}

function formatBytes(value: number | null): string {
  if (value === null) return "Unavailable";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(2)} KiB`;
  return `${(value / 1024 / 1024).toFixed(2)} MiB`;
}

function formatDelta(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value)
    ? `${value.toFixed(2)}%`
    : "Unavailable";
}

export function DigitalTwinDashboard({
  onSessionExpired,
}: DigitalTwinDashboardProps) {
  const [twins, setTwins] = useState<DigitalTwinListItem[]>([]);
  const [assessments, setAssessments] = useState<AssessmentStatus[]>([]);
  const [selectedTwinId, setSelectedTwinId] = useState("");
  const [twin, setTwin] = useState<DigitalTwinResponse | null>(null);
  const [profiles, setProfiles] = useState<BenchmarkProfile[]>([]);
  const [executions, setExecutions] = useState<BenchmarkExecution[]>([]);
  const [simulations, setSimulations] = useState<PqcSimulation[]>([]);
  const [migrationPackages, setMigrationPackages] = useState<PqcMigrationPackage[]>([]);
  const [selectedRecommendationIds, setSelectedRecommendationIds] = useState<string[]>([]);
  const [profileId, setProfileId] = useState("");
  const [componentIds, setComponentIds] = useState<string[]>([]);
  const [authorized, setAuthorized] = useState(false);
  const [simulationAuthorized, setSimulationAuthorized] = useState(false);
  const [packageAuthorized, setPackageAuthorized] = useState(false);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState("");
  const [twinCreationAuthorized, setTwinCreationAuthorized] = useState(false);
  const [sourceInputAuthorized, setSourceInputAuthorized] = useState(false);
  const [sourceArchive, setSourceArchive] = useState<File | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const baselineProfiles = profiles.filter(
    (profile) => !profile.id.startsWith("ml-kem-") && !profile.id.startsWith("ml-dsa-"),
  );
  const selectedProfile = baselineProfiles.find(
    (profile) => profile.id === profileId,
  );
  const compatibleComponents = useMemo(
    () =>
      selectedProfile && twin
        ? twin.components.filter((component) =>
            componentMatches(selectedProfile, component),
          )
        : [],
    [selectedProfile, twin],
  );
  const latestExecution = executions[0] ?? null;
  const latestSimulation = simulations[0] ?? null;
  const availableAssessments = assessments.filter(
    (assessment) =>
      assessment.status === "completed" &&
      !twins.some((item) => item.assessment_id === assessment.id),
  );

  const reportFailure = useCallback(
    (reason: unknown) => {
      if (reason instanceof ApiError && reason.status === 401) {
        onSessionExpired();
        return;
      }
      if (reason instanceof ApiError && reason.status === 404) {
        setTwin(null);
        setExecutions([]);
        setSimulations([]);
        setMigrationPackages([]);
        setSelectedRecommendationIds([]);
        setError("This Twin is no longer available to your account.");
        return;
      }
      setError(
        reason instanceof ApiError
          ? reason.message
          : "The Digital Twin service is unavailable. Try again.",
      );
    },
    [onSessionExpired],
  );

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      fetchDigitalTwins(controller.signal),
      fetchBenchmarkProfiles(controller.signal),
      fetchAssessments(controller.signal),
    ])
    .then(([availableTwins, availableProfiles, availableAssessments]) => {
        setTwins(availableTwins);
      setAssessments(availableAssessments);
      setSelectedAssessmentId(
        (current) =>
          current || availableAssessments.find(
            (assessment) =>
              assessment.status === "completed" &&
              !availableTwins.some(
                (twinItem) => twinItem.assessment_id === assessment.id,
              ),
          )?.id || "",
      );
        setProfiles(availableProfiles);
        setSelectedTwinId((current) => current || availableTwins[0]?.id || "");
        setProfileId(
          (current) =>
            current ||
            availableProfiles.find((profile) => !profile.id.startsWith("ml-"))
              ?.id ||
            "",
        );
        setError(null);
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) reportFailure(reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [reportFailure]);

  const refreshTwin = useCallback(
    async (signal?: AbortSignal) => {
      if (!selectedTwinId) {
        setTwin(null);
        setExecutions([]);
        setSimulations([]);
        setMigrationPackages([]);
        setSelectedRecommendationIds([]);
        return;
      }
      const [
        currentTwin,
        currentExecutions,
        currentSimulations,
        currentPackages,
      ] = await Promise.all([
        fetchDigitalTwin(selectedTwinId, signal),
        fetchBenchmarkExecutions(selectedTwinId, signal),
        fetchPqcSimulations(selectedTwinId, signal),
        fetchPqcMigrationPackages(selectedTwinId, signal),
      ]);
      setTwin(currentTwin);
      setExecutions(currentExecutions);
      setSimulations(currentSimulations);
      setMigrationPackages(currentPackages);
      setError(null);
    },
    [selectedTwinId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void refreshTwin(controller.signal).catch((reason: unknown) => {
      if (!controller.signal.aborted) reportFailure(reason);
    });
    return () => controller.abort();
  }, [refreshTwin, reportFailure]);

  useEffect(() => {
    if (
      !selectedTwinId ||
      (!executions.some((item) => isActive(item.status)) &&
        !simulations.some((item) => isSimulationActive(item.status)))
    ) {
      return;
    }
    const intervalId = window.setInterval(() => {
      void refreshTwin().catch(reportFailure);
    }, 2000);
    return () => window.clearInterval(intervalId);
  }, [executions, refreshTwin, reportFailure, selectedTwinId, simulations]);

  async function handleStart() {
    if (!selectedTwinId || !profileId || !authorized) return;
    setBusy(true);
    setError(null);
    try {
      const execution = await createBenchmarkExecution(
        selectedTwinId,
        profileId,
        componentIds,
      );
      setExecutions((current) => [
        execution,
        ...current.filter((item) => item.id !== execution.id),
      ]);
      setAuthorized(false);
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateTwin() {
    if (!selectedAssessmentId || !twinCreationAuthorized) return;
    setBusy(true);
    setError(null);
    try {
      const createdTwin = await createDigitalTwin(selectedAssessmentId);
      const listItem: DigitalTwinListItem = {
        id: createdTwin.id,
        assessment_id: createdTwin.assessment_id,
        status: createdTwin.status,
        version: createdTwin.version,
        component_count: createdTwin.components.length,
        created_at: createdTwin.created_at,
      };
      setTwins((current) => [
        listItem,
        ...current.filter((item) => item.id !== listItem.id),
      ]);
      setSelectedAssessmentId(
        availableAssessments.find(
          (assessment) => assessment.id !== createdTwin.assessment_id,
        )?.id ?? "",
      );
      setSelectedTwinId(createdTwin.id);
      setTwin(createdTwin);
      setExecutions([]);
      setSimulations([]);
      setMigrationPackages([]);
      setTwinCreationAuthorized(false);
      setSourceArchive(null);
      setSourceInputAuthorized(false);
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleUploadSourceArchive() {
    if (!selectedTwinId || !sourceArchive || !sourceInputAuthorized) return;
    setBusy(true);
    setError(null);
    try {
      const updatedTwin = await uploadDigitalTwinInput(
        selectedTwinId,
        sourceArchive,
        true,
      );
      setTwin(updatedTwin);
      setTwins((current) =>
        current.map((item) =>
          item.id === updatedTwin.id
            ? {
                ...item,
                status: updatedTwin.status,
                version: updatedTwin.version,
                component_count: updatedTwin.components.length,
              }
            : item,
        ),
      );
      setSourceArchive(null);
      setSourceInputAuthorized(false);
      const input = document.getElementById(
        "digital-twin-source-archive",
      ) as HTMLInputElement | null;
      if (input) input.value = "";
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleStartSimulation() {
    if (!selectedTwinId || !simulationAuthorized) return;
    setBusy(true);
    setError(null);
    try {
      const simulation = await createPqcSimulation(selectedTwinId);
      setSimulations((current) => [
        simulation,
        ...current.filter((item) => item.id !== simulation.id),
      ]);
      setSimulationAuthorized(false);
      setSelectedRecommendationIds([]);
      setPackageAuthorized(false);
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleApprovePackage() {
    if (
      !selectedTwinId ||
      !latestSimulation ||
      !packageAuthorized ||
      selectedRecommendationIds.length === 0
    ) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const migrationPackage = await approvePqcMigrationPackage(
        selectedTwinId,
        latestSimulation.id,
        selectedRecommendationIds,
      );
      setMigrationPackages((current) => [
        migrationPackage,
        ...current.filter((item) => item.id !== migrationPackage.id),
      ]);
      setPackageAuthorized(false);
      setSelectedRecommendationIds([]);
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleCancel(executionId: string) {
    if (!selectedTwinId) return;
    setBusy(true);
    setError(null);
    try {
      const execution = await cancelBenchmarkExecution(
        selectedTwinId,
        executionId,
      );
      setExecutions((current) =>
        current.map((item) => (item.id === execution.id ? execution : item)),
      );
    } catch (reason) {
      reportFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  function toggleComponent(componentId: string) {
    setComponentIds((current) =>
      current.includes(componentId)
        ? current.filter((value) => value !== componentId)
        : [...current, componentId],
    );
  }

  if (loading) {
    return (
      <section className="page-section">
        <p className="section-description" role="status">
          Loading Digital Twin data…
        </p>
      </section>
    );
  }

  return (
    <section className="page-section twin-dashboard">
      <div className="section-heading">
        <div>
          <p className="eyebrow">CONTROLLED CRYPTOGRAPHIC WORKLOADS</p>
          <h1>Digital Twin benchmarks</h1>
          <p className="section-description">
            PQC Guard runs fixed, trusted cryptographic harnesses. It does not
            execute uploaded application source or simulate the full website.
          </p>
        </div>
      </div>

      {error && (
        <div className="notice notice-error" role="alert">
          {error}
        </div>
      )}

      <div className="workspace-card">
        <p className="eyebrow">CREATE A PARTIAL INVENTORY</p>
        <h2>Create a Digital Twin</h2>
        {availableAssessments.length === 0 ? (
          <p className="workspace-card-copy">
            A completed, currently authorized TLS assessment is required.
            Complete an assessment first, or refresh after one finishes.
          </p>
        ) : (
          <>
            <label className="twin-field">
              <span>Completed assessment</span>
              <select
                value={selectedAssessmentId || availableAssessments[0].id}
                onChange={(event) =>
                  setSelectedAssessmentId(event.target.value)
                }
              >
                {availableAssessments.map((assessment) => (
                  <option key={assessment.id} value={assessment.id}>
                    Assessment {assessment.id.slice(0, 8)} ·{" "}
                    {new Date(assessment.created_at).toLocaleString()}
                  </option>
                ))}
              </select>
            </label>
            <label className="twin-consent">
              <input
                type="checkbox"
                checked={twinCreationAuthorized}
                onChange={(event) =>
                  setTwinCreationAuthorized(event.target.checked)
                }
              />
              I authorize creation of a partial Digital Twin from this
              assessment&apos;s persisted evidence.
            </label>
            <button
              type="button"
              className="primary-button twin-start-button"
              disabled={busy || !twinCreationAuthorized}
              onClick={() => void handleCreateTwin()}
            >
              {busy ? "Creating…" : "Create Digital Twin"}
            </button>
          </>
        )}
      </div>

      {twins.length === 0 ? (
        <div className="workspace-card">
          <h2>No Digital Twin is available</h2>
          <p className="workspace-card-copy">
            Create a Twin above after a TLS assessment completes. It contains
            only evidence-backed cryptographic components and is not a full
            application replica.
          </p>
        </div>
      ) : (
        <>
          <div className="twin-controls">
            <label className="twin-field">
              <span>Digital Twin</span>
              <select
                value={selectedTwinId}
                onChange={(event) => {
                  setSelectedTwinId(event.target.value);
                  setComponentIds([]);
                  setAuthorized(false);
                  setSimulationAuthorized(false);
                  setPackageAuthorized(false);
                  setSelectedRecommendationIds([]);
                }}
              >
                {twins.map((item) => (
                  <option key={item.id} value={item.id}>
                    Twin {item.id.slice(0, 8)} · {item.component_count} components
                  </option>
                ))}
              </select>
            </label>
            <span className="twin-partial-tag">PARTIAL INVENTORY</span>
          </div>

          {twin && (
            <>
              <div className="workspace-card twin-limitations">
                <h2>Coverage and limitations</h2>
                <ul>
                  {twin.limitations.map((limitation) => (
                    <li key={limitation}>{limitation}</li>
                  ))}
                </ul>
              </div>

              <div className="workspace-card">
                <p className="eyebrow">OPTIONAL AUTHORIZED INPUT</p>
                <h2>Upload dependency or configuration evidence</h2>
                <p className="workspace-card-copy">
                  Upload a ZIP archive up to 10 MiB containing supported
                  manifests such as package.json, requirements.txt,
                  pyproject.toml, or Cargo.toml. The archive is validated and
                  parsed without extraction. Raw bytes are discarded after
                  parsing; no uploaded code is executed or installed.
                </p>
                <label className="twin-field">
                  <span>ZIP archive</span>
                  <input
                    id="digital-twin-source-archive"
                    type="file"
                    accept=".zip,application/zip"
                    onChange={(event) =>
                      setSourceArchive(event.target.files?.[0] ?? null)
                    }
                  />
                </label>
                <label className="twin-consent">
                  <input
                    type="checkbox"
                    checked={sourceInputAuthorized}
                    onChange={(event) =>
                      setSourceInputAuthorized(event.target.checked)
                    }
                  />
                  I am authorized to upload this archive for parsing into
                  metadata. It may contain no credentials, secrets, or private
                  keys.
                </label>
                <button
                  type="button"
                  className="secondary-button"
                  disabled={
                    busy ||
                    !sourceArchive ||
                    sourceArchive.size > 10 * 1024 * 1024 ||
                    !sourceInputAuthorized
                  }
                  onClick={() => void handleUploadSourceArchive()}
                >
                  {busy ? "Validating…" : "Validate and add archive"}
                </button>
                {sourceArchive && sourceArchive.size > 10 * 1024 * 1024 && (
                  <p className="execution-failure" role="alert">
                    Archive exceeds the 10 MiB upload limit.
                  </p>
                )}
              </div>

              <div className="workspace-card">
                <div className="workspace-card-header">
                  <div>
                    <p className="eyebrow">EVIDENCE-BACKED INVENTORY</p>
                    <h2>Components</h2>
                  </div>
                  <span className="coming-label">
                    {twin.components.length} RECORDED
                  </span>
                </div>
                {twin.components.length === 0 ? (
                  <p className="workspace-card-copy">
                    This Twin has no mapped components to display.
                  </p>
                ) : (
                  <div className="twin-component-grid">
                    {twin.components.map((component) => (
                      <article className="twin-component" key={component.id}>
                        <div>
                          <strong>{component.name}</strong>
                          <span>{component.component_type.replace(/_/g, " ")}</span>
                        </div>
                        <p>
                          {component.algorithm ??
                            component.public_key_algorithm ??
                            component.algorithm_family ??
                            "Algorithm unknown"}
                        </p>
                        <small>
                          {component.source_kind.replace(/_/g, " ")} ·{" "}
                          {component.verification_status}
                        </small>
                      </article>
                    ))}
                  </div>
                )}
                <h3>Declared dependency relationships</h3>
                {twin.dependencies.length === 0 ? (
                  <p className="workspace-card-copy">
                    No dependency relationships were declared in the uploaded
                    supported manifests.
                  </p>
                ) : (
                  <ul className="report-list">
                    {twin.dependencies.map((dependency) => {
                      const source = twin.components.find(
                        (item) => item.id === dependency.source_component_id,
                      );
                      const target = twin.components.find(
                        (item) => item.id === dependency.target_component_id,
                      );
                      return (
                        <li
                          key={`${dependency.source_component_id}-${dependency.target_component_id}`}
                        >
                          {source?.name ?? "Unknown source"} →{" "}
                          {target?.name ?? "Unknown dependency"} (
                          {dependency.relationship_type})
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>

              <div className="workspace-card">
                <p className="eyebrow">EVIDENCE-BASED MIGRATION SIMULATION</p>
                <h2>Classical versus PQC workloads</h2>
                <p className="workspace-card-copy">
                  Runs the fixed PQC Guard harnesses for ML-KEM-512/768/1024
                  and ML-DSA-44/65/87, plus RSA/ECDSA/ECDH baselines in the same
                  runner image. No customer code is executed. Results describe
                  cryptographic operations, not application compatibility.
                </p>
                <p className="workspace-card-copy">
                  AES and other symmetric encryption are assessed separately;
                  they are not replaced by ML-KEM or ML-DSA.
                </p>
                <label className="twin-consent">
                  <input
                    type="checkbox"
                    checked={simulationAuthorized}
                    onChange={(event) =>
                      setSimulationAuthorized(event.target.checked)
                    }
                  />
                  I authorize all fixed classical and PQC benchmark profiles
                  for this Digital Twin.
                </label>
                <button
                  type="button"
                  className="primary-button twin-start-button"
                  disabled={!simulationAuthorized || busy}
                  onClick={() => void handleStartSimulation()}
                >
                  {busy ? "Submitting…" : "Start PQC simulation"}
                </button>
                {simulations.length === 0 ? (
                  <p className="workspace-card-copy">
                    No PQC migration simulation has been requested.
                  </p>
                ) : (
                  <div className="execution-list">
                    {simulations.map((simulation) => (
                      <div className="execution-row" key={simulation.id}>
                        <div>
                          <strong>Simulation {simulation.id.slice(0, 8)}</strong>
                          <span>{simulation.created_at}</span>
                        </div>
                        <span
                          className={`execution-status status-${simulation.status}`}
                        >
                          {simulation.status}
                        </span>
                        {simulation.failure_code && (
                          <span>{simulation.failure_code}</span>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {latestSimulation && (
                <PqcSimulationResults
                  simulation={latestSimulation}
                  components={twin.components}
                />
              )}

              {latestSimulation &&
                ["completed", "partial"].includes(latestSimulation.status) && (
                  <div className="workspace-card">
                    <p className="eyebrow">OWNER-APPROVED MIGRATION PACKAGE</p>
                    <h2>Review supported recommendations</h2>
                    <p className="workspace-card-copy">
                      This records your approval of selected evidence-backed
                      algorithm recommendations. It is not a file patch or
                      deployment authorization. No configuration is backed up,
                      changed, verified, or rolled back by this package.
                    </p>
                    {latestSimulation.recommendations
                      .filter(
                        (recommendation) =>
                          recommendation.supported_by_evidence &&
                          recommendation.component_id !== null &&
                          recommendation.proposed_algorithm !== null &&
                          recommendation.parameter_set !== null,
                      )
                      .map((recommendation) => {
                        const checked = selectedRecommendationIds.includes(
                          recommendation.id,
                        );
                        const component = twin.components.find(
                          (item) => item.id === recommendation.component_id,
                        );
                        return (
                          <label
                            className="migration-recommendation"
                            key={recommendation.id}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() =>
                                setSelectedRecommendationIds((current) =>
                                  checked
                                    ? current.filter(
                                        (id) => id !== recommendation.id,
                                      )
                                    : [...current, recommendation.id],
                                )
                              }
                            />
                            <span>
                              <strong>
                                {component?.name ?? "Component unavailable"}
                              </strong>
                              <span>
                                {recommendation.original_algorithm ??
                                  "Algorithm unknown"}{" "}
                                → {recommendation.proposed_algorithm} (
                                {recommendation.parameter_set})
                              </span>
                              <small>
                                Source reference:{" "}
                                {typeof recommendation.evidence.source_ref ===
                                "string"
                                  ? recommendation.evidence.source_ref
                                  : component?.source_ref ?? "Unavailable"}
                              </small>
                            </span>
                          </label>
                        );
                      })}
                    {latestSimulation.recommendations.filter(
                      (recommendation) =>
                        recommendation.supported_by_evidence &&
                        recommendation.component_id !== null &&
                        recommendation.proposed_algorithm !== null &&
                        recommendation.parameter_set !== null,
                    ).length === 0 && (
                      <p className="workspace-card-copy">
                        There are no supported, component-linked algorithm
                        recommendations to approve.
                      </p>
                    )}
                    <label className="twin-consent">
                      <input
                        type="checkbox"
                        checked={packageAuthorized}
                        onChange={(event) =>
                          setPackageAuthorized(event.target.checked)
                        }
                      />
                      I approve creating an immutable package containing only
                      the selected recommendations and evidence. This does not
                      authorize production deployment.
                    </label>
                    <button
                      type="button"
                      className="primary-button twin-start-button"
                      disabled={
                        busy ||
                        !packageAuthorized ||
                        selectedRecommendationIds.length === 0
                      }
                      onClick={() => void handleApprovePackage()}
                    >
                      Create approved package
                    </button>
                    {migrationPackages.length > 0 && (
                      <div className="execution-list">
                        {migrationPackages.map((migrationPackage) => (
                          <article
                            className="measurement-card"
                            key={migrationPackage.id}
                          >
                            <strong>
                              Approved package {migrationPackage.id}
                            </strong>
                            <p>
                              Package v{migrationPackage.package_version} ·{" "}
                              {migrationPackage.change_set.length} selected
                              recommendation(s) · Twin version{" "}
                              {migrationPackage.source_twin_version}
                            </p>
                            <small>
                              SHA-256 integrity digest{" "}
                              {migrationPackage.manifest_sha256} ·
                              execution {migrationPackage.execution_status} ·
                              backup {migrationPackage.backup_status} ·
                              rollback {migrationPackage.rollback_status}
                            </small>
                            <ul className="report-list">
                              {migrationPackage.change_set.map((change) => (
                                <li key={change.recommendation_id}>
                                  {change.component_name}:{" "}
                                  {change.original_algorithm ?? "unknown"} →{" "}
                                  {change.target_algorithm} · evidence{" "}
                                  {change.source_ref}
                                </li>
                              ))}
                            </ul>
                          </article>
                        ))}
                      </div>
                    )}
                  </div>
                )}

              <div className="workspace-card">
                <p className="eyebrow">NEW BASELINE RUN</p>
                <h2>Choose a trusted benchmark profile</h2>
                <p className="workspace-card-copy">
                  Parameters, warm-ups, repetitions, and algorithms are fixed
                  by the versioned profile. No command, source code, environment
                  variable, or Docker setting can be submitted here.
                </p>
                <label className="twin-field">
                  <span>Profile</span>
                  <select
                    value={profileId}
                    onChange={(event) => {
                      setProfileId(event.target.value);
                      setComponentIds([]);
                    }}
                  >
                    {baselineProfiles.map((profile) => (
                      <option key={profile.id} value={profile.id}>
                        {profile.name}
                      </option>
                    ))}
                  </select>
                </label>
                {selectedProfile && (
                  <div className="profile-facts">
                    <span>Profile v{selectedProfile.version}</span>
                    <span>{selectedProfile.algorithm}</span>
                    <span>
                      {Object.entries(selectedProfile.library_versions)
                        .map(([library, version]) => `${library} ${version}`)
                        .join(", ")}
                    </span>
                    <span>
                      {selectedProfile.warmup_iterations} warm-ups ·{" "}
                      {selectedProfile.repetitions} ×{" "}
                      {selectedProfile.samples_per_repetition} samples
                    </span>
                  </div>
                )}
                {compatibleComponents.length > 0 && (
                  <fieldset className="twin-component-selection">
                    <legend>
                      Optional component references (not application-code
                      measurements)
                    </legend>
                    {compatibleComponents.map((component) => (
                      <label key={component.id}>
                        <input
                          type="checkbox"
                          checked={componentIds.includes(component.id)}
                          onChange={() => toggleComponent(component.id)}
                        />
                        {component.name}
                      </label>
                    ))}
                  </fieldset>
                )}
                <label className="twin-consent">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(event) => setAuthorized(event.target.checked)}
                  />
                  I authorize this controlled benchmark for the selected Twin.
                  I understand uploaded application source is not executed.
                </label>
                <button
                  type="button"
                  className="primary-button twin-start-button"
                  disabled={!authorized || busy || !selectedProfile}
                  onClick={() => void handleStart()}
                >
                  {busy ? "Submitting…" : "Start baseline benchmark"}
                </button>
              </div>

              <div className="workspace-card">
                <div className="workspace-card-header">
                  <div>
                    <p className="eyebrow">PERSISTED RUN HISTORY</p>
                    <h2>Executions</h2>
                  </div>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => void refreshTwin().catch(reportFailure)}
                  >
                    Refresh
                  </button>
                </div>
                {executions.length === 0 ? (
                  <p className="workspace-card-copy">
                    No benchmark has been requested for this Twin.
                  </p>
                ) : (
                  <>
                    <div className="execution-list">
                      {executions.map((execution) => (
                        <div className="execution-row" key={execution.id}>
                          <div>
                            <strong>{execution.profile_id}</strong>
                            <span>{execution.created_at}</span>
                          </div>
                          <span className={`execution-status status-${execution.status}`}>
                            {execution.status}
                          </span>
                          {isActive(execution.status) && (
                            <button
                              type="button"
                              className="text-button"
                              disabled={busy}
                              onClick={() =>
                                void handleCancel(execution.id)
                              }
                            >
                              Cancel
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                    {latestExecution && (
                      <ExecutionResults
                        execution={latestExecution}
                        components={twin.components}
                      />
                    )}
                  </>
                )}
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}

function PqcSimulationResults({
  simulation,
  components,
}: {
  simulation: PqcSimulation;
  components: DigitalTwinComponent[];
}) {
  const componentNames = new Map(
    components.map((component) => [component.id, component.name]),
  );
  const parameterSets = simulation.benchmark_executions
    .map((execution) => execution.profile_id)
    .filter((profileId) => profileId.startsWith("ml-kem-") || profileId.startsWith("ml-dsa-"));
  const limitations = simulation.impact_report?.findings.limitations;

  return (
    <div className="workspace-card">
      <div className="workspace-card-header">
        <div>
          <p className="eyebrow">PERSISTED MIGRATION ANALYSIS</p>
          <h2>Simulation results</h2>
        </div>
        <span className={`execution-status status-${simulation.status}`}>
          {simulation.status}
        </span>
      </div>
      <p className="workspace-card-copy">
        Profile v{simulation.profile_version} · Twin version{" "}
        {simulation.source_twin_version}
      </p>
      <details className="execution-environment">
        <summary>Benchmark environment and methodology metadata</summary>
        <p>
          Runner image:{" "}
          {simulation.runner_image_digest ?? "digest unavailable"}
        </p>
        {simulation.environment ? (
          <pre>{JSON.stringify(simulation.environment, null, 2)}</pre>
        ) : (
          <p className="workspace-card-copy">
            Environment metadata is not available yet.
          </p>
        )}
      </details>
      {simulation.failure_code && (
        <p className="execution-failure" role="alert">
          Some benchmark work failed: {simulation.failure_code}
        </p>
      )}
      <h3>Available PQC parameter sets</h3>
      {parameterSets.length ? (
        <p>{parameterSets.join(", ")}</p>
      ) : (
        <p className="workspace-card-copy">Parameter-set jobs are unavailable.</p>
      )}

      <h3>Detected components and recommendations</h3>
      {simulation.recommendations.length === 0 ? (
        <p className="workspace-card-copy">
          No evidence-backed cryptographic components are available for
          recommendations. Unknown roles remain unknown.
        </p>
      ) : (
        <div className="execution-list">
          {simulation.recommendations.map((recommendation) => (
            <article className="measurement-card" key={recommendation.id}>
              <strong>
                {recommendation.component_id
                  ? componentNames.get(recommendation.component_id) ??
                    "Component unavailable"
                  : "Component not identified"}
              </strong>
              <p>
                {recommendation.original_algorithm ?? "Algorithm unknown"} ·{" "}
                {recommendation.original_role ?? "role unknown"} →{" "}
                {recommendation.proposed_algorithm ?? "No direct replacement"}
                {recommendation.parameter_set
                  ? ` (${recommendation.parameter_set})`
                  : ""}
              </p>
              <small>
                Evidence confidence {recommendation.confidence.toFixed(2)} ·{" "}
                {recommendation.supported_by_evidence
                  ? "role supported by stored evidence"
                  : "insufficient evidence for a replacement"}
              </small>
              <ul>
                {recommendation.compatibility_considerations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      )}

      <h3>Measured classical and PQC workloads</h3>
      {simulation.benchmark_executions.map((execution) => (
        <section className="execution-results" key={execution.id}>
          <div className="execution-row">
            <strong>{execution.profile_id}</strong>
            <span className={`execution-status status-${execution.status}`}>
              {execution.status}
            </span>
            {execution.failure_code && <span>{execution.failure_code}</span>}
          </div>
          <details className="execution-environment">
            <summary>Profile and runner metadata</summary>
            <p>
              Profile v{execution.profile_version} · attempt{" "}
              {execution.attempt_count} · runner image{" "}
              {execution.runner_image_digest ?? "digest unavailable"}
            </p>
            {execution.environment ? (
              <pre>
                {JSON.stringify(
                  {
                    parameters: execution.parameters,
                    environment: execution.environment,
                  },
                  null,
                  2,
                )}
              </pre>
            ) : (
              <p className="workspace-card-copy">
                Runner environment is not available yet.
              </p>
            )}
          </details>
          {execution.measurements.map((measurement) => (
            <article className="measurement-card" key={measurement.id}>
              <div className="measurement-heading">
                <strong>{measurement.operation_key.replace(/_/g, " ")}</strong>
                <span>{measurement.algorithm}</span>
              </div>
              <dl className="measurement-grid">
                <div>
                  <dt>Avg / median / p95 latency</dt>
                  <dd>{formatNumber(measurement.metrics.average_latency_ms)} ms</dd>
                  <dd>
                    {formatNumber(measurement.metrics.median_latency_ms)} /{" "}
                    {formatNumber(measurement.metrics.p95_latency_ms)} ms
                  </dd>
                </div>
                <div>
                  <dt>Throughput</dt>
                  <dd>
                    {formatNumber(measurement.metrics.operations_per_second)} ops/s
                  </dd>
                </div>
                <div>
                  <dt>Public key</dt>
                  <dd>{formatBytes(measurement.metrics.public_key_size_bytes)}</dd>
                </div>
                <div>
                  <dt>Private key</dt>
                  <dd>{formatBytes(measurement.metrics.private_key_size_bytes)}</dd>
                </div>
                <div>
                  <dt>Ciphertext</dt>
                  <dd>{formatBytes(measurement.metrics.ciphertext_size_bytes)}</dd>
                </div>
                <div>
                  <dt>Signature</dt>
                  <dd>{formatBytes(measurement.metrics.signature_size_bytes)}</dd>
                </div>
                <div>
                  <dt>CPU usage</dt>
                  <dd>{formatNumber(measurement.metrics.cpu_usage_percent)}%</dd>
                </div>
                <div>
                  <dt>Peak memory</dt>
                  <dd>{formatBytes(measurement.metrics.peak_memory_bytes)}</dd>
                </div>
                <div>
                  <dt>Successful / failed</dt>
                  <dd>
                    {measurement.metrics.successful_operations} /{" "}
                    {measurement.metrics.failed_operations}
                  </dd>
                </div>
                <div>
                  <dt>Error rate / samples</dt>
                  <dd>
                    {(measurement.metrics.error_rate * 100).toFixed(2)}% /{" "}
                    {measurement.metrics.sample_count}
                  </dd>
                </div>
              </dl>
              {measurement.metrics.unavailable_metrics.length > 0 && (
                <p className="unavailable-metrics">
                  Unavailable:{" "}
                  {measurement.metrics.unavailable_metrics.join(", ")}
                </p>
              )}
            </article>
          ))}
        </section>
      ))}

      <h3>Classical versus PQC impact</h3>
      {simulation.comparisons.length === 0 ? (
        <p className="workspace-card-copy">
          Comparisons are unavailable until matching benchmark operations
          complete. Missing or zero-denominator metrics remain unavailable.
        </p>
      ) : (
        <div className="execution-list">
          {simulation.comparisons.map((comparison) => (
            <article className="measurement-card" key={comparison.id}>
              <strong>
                {comparison.comparison_kind.replace(/_/g, " ")} ·{" "}
                {comparison.operation_key.replace(/_/g, " ")}
              </strong>
              <p>
                Latency overhead:{" "}
                {formatDelta(
                  comparison.derived_metrics.latency_overhead_percent,
                )}{" "}
                · Throughput difference:{" "}
                {formatDelta(
                  comparison.derived_metrics.throughput_difference_percent,
                )}
              </p>
              <p>
                Public-key size:{" "}
                {formatDelta(
                  comparison.derived_metrics.public_key_size_difference_percent,
                )}{" "}
                · Ciphertext size:{" "}
                {formatDelta(
                  comparison.derived_metrics.ciphertext_size_difference_percent,
                )}{" "}
                · Signature size:{" "}
                {formatDelta(
                  comparison.derived_metrics.signature_size_difference_percent,
                )}
              </p>
              <small>
                {comparison.environment_comparable
                  ? "Same runner environment"
                  : "Environment differs; comparison is not controlled"}
                {comparison.limitation ? ` · ${comparison.limitation}` : ""}
              </small>
            </article>
          ))}
        </div>
      )}

      <h3>Impact report</h3>
      {simulation.impact_report ? (
        <div>
          <p>
            Persisted impact report v{simulation.impact_report.report_version} ·{" "}
            {simulation.impact_report.created_at}
          </p>
          <p>
            Comparisons recorded:{" "}
            {typeof simulation.impact_report.findings.comparison_count ===
            "number"
              ? simulation.impact_report.findings.comparison_count
              : "Unavailable"}
          </p>
          {Array.isArray(limitations) && (
            <ul>
              {limitations
                .filter((item): item is string => typeof item === "string")
                .map((item) => (
                  <li key={item}>{item}</li>
                ))}
            </ul>
          )}
        </div>
      ) : (
        <p className="workspace-card-copy" role="status">
          The impact report will appear when all benchmark jobs reach a terminal
          state.
        </p>
      )}
    </div>
  );
}

function ExecutionResults({
  execution,
  components,
}: {
  execution: BenchmarkExecution;
  components: DigitalTwinComponent[];
}) {
  const componentNames = new Map(
    components.map((component) => [component.id, component.name]),
  );

  return (
    <div className="execution-results">
      <h3>Latest run results</h3>
      {execution.status === "failed" && (
        <p className="execution-failure" role="alert">
          Run failed: {execution.failure_code ?? "failure code unavailable"}
        </p>
      )}
      {execution.status === "queued" && (
        <p className="workspace-card-copy">Waiting for the supervisor.</p>
      )}
      {execution.status === "running" && (
        <p className="workspace-card-copy">Benchmark is running.</p>
      )}
      {execution.status === "cancelling" && (
        <p className="workspace-card-copy">Cancellation is being processed.</p>
      )}
      {execution.status === "cancelled" && (
        <p className="workspace-card-copy">The run was cancelled.</p>
      )}
      {execution.measurements.map((measurement) => (
        <article className="measurement-card" key={measurement.id}>
          <div className="measurement-heading">
            <strong>{measurement.operation_key.replace(/_/g, " ")}</strong>
            <span>{measurement.algorithm}</span>
            {measurement.component_id && (
              <span>
                Component:{" "}
                {componentNames.get(measurement.component_id) ??
                  "component unavailable"}
              </span>
            )}
          </div>
          <dl className="measurement-grid">
            <div>
              <dt>Average latency</dt>
              <dd>{formatNumber(measurement.metrics.average_latency_ms)} ms</dd>
            </div>
            <div>
              <dt>Median latency</dt>
              <dd>{formatNumber(measurement.metrics.median_latency_ms)} ms</dd>
            </div>
            <div>
              <dt>p95 latency</dt>
              <dd>{formatNumber(measurement.metrics.p95_latency_ms)} ms</dd>
            </div>
            <div>
              <dt>Throughput</dt>
              <dd>
                {formatNumber(measurement.metrics.operations_per_second)} ops/s
              </dd>
            </div>
            <div>
              <dt>CPU usage</dt>
              <dd>{formatNumber(measurement.metrics.cpu_usage_percent)}%</dd>
            </div>
            <div>
              <dt>Peak memory</dt>
              <dd>{formatBytes(measurement.metrics.peak_memory_bytes)}</dd>
            </div>
            <div>
              <dt>Successful operations</dt>
              <dd>{measurement.metrics.successful_operations}</dd>
            </div>
            <div>
              <dt>Failed operations / error rate</dt>
              <dd>
                {measurement.metrics.failed_operations} /{" "}
                {(measurement.metrics.error_rate * 100).toFixed(2)}%
              </dd>
            </div>
          </dl>
          {measurement.metrics.unavailable_metrics.length > 0 && (
            <p className="unavailable-metrics">
              Unavailable: {measurement.metrics.unavailable_metrics.join(", ")}
            </p>
          )}
        </article>
      ))}
      {execution.status === "completed" &&
        execution.measurements.length === 0 && (
          <p className="execution-failure">
            Execution completed without persisted measurements.
          </p>
        )}
      {execution.environment && (
        <details className="execution-environment">
          <summary>Measurement environment and limits</summary>
          <p>
            Runner image:{" "}
            {execution.runner_image_digest ?? "digest unavailable"}
          </p>
          <pre>{JSON.stringify(execution.environment, null, 2)}</pre>
        </details>
      )}
    </div>
  );
}
