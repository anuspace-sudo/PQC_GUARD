import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  createLocalLabAssessment,
  fetchLocalLabAssessment,
  fetchLocalLabAssessments,
  fetchLocalLabTargets,
  registerLocalLabTarget,
  type LocalLabAssessment as LocalLabAssessmentRecord,
  type LocalLabTarget,
} from "../lib/api";

interface LocalLabAssessmentProps {
  isAdministrator: boolean;
  onSessionExpired: () => void;
}

export function LocalLabAssessment({
  isAdministrator,
  onSessionExpired,
}: LocalLabAssessmentProps) {
  const [targets, setTargets] = useState<LocalLabTarget[]>([]);
  const [assessments, setAssessments] = useState<LocalLabAssessmentRecord[]>([]);
  const [selectedAssessment, setSelectedAssessment] =
    useState<LocalLabAssessmentRecord | null>(null);
  const [registerAuthorized, setRegisterAuthorized] = useState(false);
  const [assessmentAuthorized, setAssessmentAuthorized] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleFailure = useCallback(
    (reason: unknown) => {
      if (reason instanceof ApiError && reason.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        reason instanceof ApiError
          ? reason.message
          : "The local lab assessment could not be completed.",
      );
    },
    [onSessionExpired],
  );

  const refresh = useCallback(async (signal?: AbortSignal) => {
    const [currentTargets, currentAssessments] = await Promise.all([
      fetchLocalLabTargets(signal),
      fetchLocalLabAssessments(signal),
    ]);
    setTargets(currentTargets);
    setAssessments(currentAssessments);
    setError(null);
  }, []);

  useEffect(() => {
    if (!isAdministrator) return;
    const controller = new AbortController();
    void refresh(controller.signal)
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) handleFailure(reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [handleFailure, isAdministrator, refresh]);

  if (!isAdministrator) return null;

  async function handleRegisterTarget() {
    if (!registerAuthorized) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const target = await registerLocalLabTarget();
      setTargets((current) => [
        target,
        ...current.filter((item) => item.id !== target.id),
      ]);
      setRegisterAuthorized(false);
      setNotice("The configured Juice Shop target is registered for this administrator.");
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleStartAssessment(targetId: string) {
    if (!assessmentAuthorized) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    setSelectedAssessment(null);
    try {
      const assessment = await createLocalLabAssessment(targetId);
      setAssessments((current) => [
        assessment,
        ...current.filter((item) => item.id !== assessment.id),
      ]);
      setSelectedAssessment(assessment);
      setAssessmentAuthorized(false);
      setNotice(
        assessment.status === "completed"
          ? "The bounded local HTTP check completed and its result is persisted."
          : "The bounded local HTTP check failed; its status and available details are persisted.",
      );
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleViewAssessment(assessmentId: string) {
    setBusy(true);
    setError(null);
    try {
      setSelectedAssessment(await fetchLocalLabAssessment(assessmentId));
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="workspace-card local-lab-panel" aria-labelledby="local-lab-title">
      <div className="workspace-card-header">
        <div>
          <p className="eyebrow">LOCAL LAB</p>
          <h2 id="local-lab-title">Local Lab Assessment</h2>
        </div>
        <span className="coming-label">ADMIN ONLY</span>
      </div>
      <p className="workspace-card-copy">
        Assess only the configured OWASP Juice Shop Docker service. This does
        not accept arbitrary URLs and does not change the public website
        ownership workflow.
      </p>

      {error && <div className="notice notice-error" role="alert">{error}</div>}
      {notice && <div className="assessment-notice" role="status">{notice}</div>}
      {loading ? (
        <p className="section-description" role="status">
          Loading local lab targets and results…
        </p>
      ) : (
        <>
          {targets.length === 0 ? (
            <div className="local-lab-step">
              <label className="twin-field">
                <span>Juice Shop target</span>
                <select value="juice_shop" disabled aria-label="Juice Shop target">
                  <option value="juice_shop">OWASP Juice Shop · HTTP · port 3000</option>
                </select>
              </label>
              <label className="twin-consent">
                <input
                  type="checkbox"
                  checked={registerAuthorized}
                  onChange={(event) => setRegisterAuthorized(event.target.checked)}
                />
                I am authorized by the lab owner to register this local Juice
                Shop service.
              </label>
              <button
                type="button"
                className="primary-button"
                disabled={busy || !registerAuthorized}
                onClick={() => void handleRegisterTarget()}
              >
                {busy ? "Registering…" : "Register Juice Shop target"}
              </button>
            </div>
          ) : (
            <>
              {targets.map((target) => (
                <div className="local-lab-step" key={target.id}>
                  <label className="twin-field">
                    <span>Juice Shop target</span>
                    <select value={target.id} disabled aria-label="Juice Shop target">
                      <option value={target.id}>
                        {target.label} · HTTP · port 3000
                      </option>
                    </select>
                  </label>
                  <label className="twin-consent">
                    <input
                      type="checkbox"
                      checked={assessmentAuthorized}
                      onChange={(event) =>
                        setAssessmentAuthorized(event.target.checked)
                      }
                    />
                    I explicitly authorize a bounded HTTP connectivity and
                    configuration check of this local lab target.
                  </label>
                  <button
                    type="button"
                    className="primary-button"
                    disabled={busy || !assessmentAuthorized}
                    onClick={() => void handleStartAssessment(target.id)}
                  >
                    {busy ? "Running local check…" : "Start local lab assessment"}
                  </button>
                </div>
              ))}
            </>
          )}

          {busy && (
            <p className="workspace-card-copy" role="status">
              LOCAL LAB assessment running. The check is time-limited and
              performs one HTTP request.
            </p>
          )}
          {assessments.length > 0 && (
            <div className="assessment-list" aria-label="Local lab assessment history">
              {assessments.map((assessment) => (
                <article className="assessment-row" key={assessment.id}>
                  <div className="assessment-row-heading">
                    <div>
                      <strong>LOCAL LAB · OWASP Juice Shop</strong>
                      <span>
                        Assessment {assessment.id.slice(0, 8)} ·{" "}
                        {new Date(assessment.created_at).toLocaleString()}
                      </span>
                      {assessment.failure_code && (
                        <span className="execution-failure">
                          Failure: {assessment.failure_code}
                        </span>
                      )}
                    </div>
                    <span className={`execution-status status-${assessment.status}`}>
                      {assessment.status}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={busy}
                    onClick={() => void handleViewAssessment(assessment.id)}
                  >
                    View persisted LOCAL LAB result
                  </button>
                </article>
              ))}
            </div>
          )}
          {selectedAssessment?.result && (
            <LocalLabResult assessment={selectedAssessment} />
          )}
          {selectedAssessment?.status === "running" && (
            <p className="workspace-card-copy" role="status">
              LOCAL LAB assessment is still running.
            </p>
          )}
        </>
      )}
    </section>
  );
}

function LocalLabResult({
  assessment,
}: {
  assessment: LocalLabAssessmentRecord;
}) {
  const result = assessment.result;
  if (!result) return null;

  return (
    <section className="measurement-card local-lab-result" aria-label="LOCAL LAB result">
      <p className="eyebrow">LOCAL LAB · PERSISTED RESULT</p>
      <h3>OWASP Juice Shop connectivity and configuration</h3>
      <p>
        Connectivity: {result.connectivity}
        {result.http_status_code !== null
          ? ` · HTTP ${result.http_status_code}`
          : ""}
        {result.redirect_observed ? " · redirect observed, not followed" : ""}
      </p>
      <p>
        TLS: not assessed · Cryptographic inventory: not performed · PQC
        compatibility: not assessed
      </p>
      <h4>Observed HTTP security-header presence</h4>
      <ul className="report-list">
        {Object.entries(result.security_headers).map(([header, state]) => (
          <li key={header}>
            {header}: {state}
          </li>
        ))}
      </ul>
      <h4>Scope limitations</h4>
      <ul className="report-list">
        {result.limitations.map((limitation) => (
          <li key={limitation}>{limitation}</li>
        ))}
      </ul>
    </section>
  );
}
