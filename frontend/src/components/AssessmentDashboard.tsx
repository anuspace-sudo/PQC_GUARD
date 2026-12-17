import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  createAssessment,
  fetchAssessmentReport,
  fetchAssessments,
  fetchWebsiteVerificationInstructions,
  fetchWebsites,
  resendWebsiteVerificationChallenge,
  submitWebsite,
  verifyWebsite,
  type AssessmentReport,
  type AssessmentStatus,
  type WebsiteStatus,
  type WebsiteVerificationInstructions,
} from "../lib/api";
import { LocalLabAssessment } from "./LocalLabAssessment";

interface AssessmentDashboardProps {
  isAdministrator?: boolean;
  onSessionExpired: () => void;
}

function isActiveAssessment(status: AssessmentStatus["status"]): boolean {
  return status === "queued" || status === "running";
}

export function AssessmentDashboard({
  isAdministrator = false,
  onSessionExpired,
}: AssessmentDashboardProps) {
  const [websites, setWebsites] = useState<WebsiteStatus[]>([]);
  const [assessments, setAssessments] = useState<AssessmentStatus[]>([]);
  const [selectedWebsiteId, setSelectedWebsiteId] = useState("");
  const [instructions, setInstructions] =
    useState<WebsiteVerificationInstructions | null>(null);
  const [report, setReport] = useState<AssessmentReport | null>(null);
  const [reportAssessmentId, setReportAssessmentId] = useState("");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [assessmentAuthorized, setAssessmentAuthorized] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const selectedVerifiedWebsiteId = websites.some(
    (website) =>
      website.id === selectedWebsiteId && website.status === "verified",
  )
    ? selectedWebsiteId
    : websites.find((website) => website.status === "verified")?.id ?? "";

  const handleFailure = useCallback(
    (reason: unknown) => {
      if (reason instanceof ApiError && reason.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        reason instanceof ApiError
          ? reason.message
          : "The assessment service is unavailable. Try again.",
      );
    },
    [onSessionExpired],
  );

  const refresh = useCallback(async (signal?: AbortSignal) => {
    const [currentWebsites, currentAssessments] = await Promise.all([
      fetchWebsites(signal),
      fetchAssessments(signal),
    ]);
    setWebsites(currentWebsites);
    setAssessments(currentAssessments);
    setSelectedWebsiteId((current) =>
      current && currentWebsites.some((website) => website.id === current)
        ? current
        : currentWebsites[0]?.id ?? "",
    );
    setError(null);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal)
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) handleFailure(reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [handleFailure, refresh]);

  useEffect(() => {
    if (!assessments.some((assessment) => isActiveAssessment(assessment.status))) {
      return;
    }
    const intervalId = window.setInterval(() => {
      void refresh().catch(handleFailure);
    }, 3000);
    return () => window.clearInterval(intervalId);
  }, [assessments, handleFailure, refresh]);

  async function handleSubmitWebsite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    let parsed: URL;
    try {
      parsed = new URL(websiteUrl);
    } catch {
      setError("Enter a valid website URL.");
      return;
    }
    if (!["http:", "https:"].includes(parsed.protocol)) {
      setError("Enter a website URL that starts with http:// or https://.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const website = await submitWebsite(websiteUrl);
      setWebsites((current) => [
        website,
        ...current.filter((item) => item.id !== website.id),
      ]);
      setSelectedWebsiteId(website.id);
      setWebsiteUrl("");
      setInstructions(null);
      setNotice(
        "Website added. Publish the provided DNS TXT record to prove ownership.",
      );
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleGetInstructions(websiteId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setInstructions(await fetchWebsiteVerificationInstructions(websiteId));
      setSelectedWebsiteId(websiteId);
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyWebsite(websiteId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await verifyWebsite(websiteId);
      await refresh();
      setInstructions(null);
      setNotice(
        result.verified
          ? "DNS ownership verified. You can now authorize a TLS assessment."
          : "The DNS record was not verified yet. Confirm it is published and try again.",
      );
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleResendChallenge(websiteId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const website = await resendWebsiteVerificationChallenge(websiteId);
      setWebsites((current) =>
        current.map((item) => (item.id === website.id ? website : item)),
      );
      setSelectedWebsiteId(website.id);
      setInstructions(null);
      setNotice("A new verification challenge is ready to publish.");
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateAssessment(websiteId: string) {
    if (!assessmentAuthorized) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const key = crypto.randomUUID();
      const assessment = await createAssessment(websiteId, key);
      setAssessments((current) => [
        assessment,
        ...current.filter((item) => item.id !== assessment.id),
      ]);
      setAssessmentAuthorized(false);
      setNotice(
        "Assessment request queued. The report will be available after the worker finishes.",
      );
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  async function handleViewReport(assessmentId: string) {
    setBusy(true);
    setError(null);
    try {
      setReport(await fetchAssessmentReport(assessmentId));
      setReportAssessmentId(assessmentId);
    } catch (reason) {
      handleFailure(reason);
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <section className="page-section">
        <p className="section-description" role="status">
          Loading websites and assessments…
        </p>
      </section>
    );
  }

  return (
    <section className="page-section assessment-dashboard">
      <div className="section-heading">
        <div>
          <p className="eyebrow">AUTHORIZED TLS ASSESSMENT</p>
          <h1>Websites and assessments</h1>
          <p className="section-description">
            Verify control of a website before requesting a bounded TLS-only
            assessment. No HTTP crawling or website changes are performed.
          </p>
        </div>
        <button
          type="button"
          className="secondary-button"
          onClick={() => void refresh().catch(handleFailure)}
        >
          Refresh
        </button>
      </div>

      {error && (
        <div className="notice notice-error" role="alert">
          {error}
        </div>
      )}
      {notice && (
        <div className="assessment-notice" role="status">
          {notice}
        </div>
      )}

      <div className="workspace-card">
        <p className="eyebrow">STEP 1</p>
        <h2>Register a website</h2>
        <p className="workspace-card-copy">
          Submit a public website you are authorized to assess. Ownership is
          confirmed with a DNS TXT challenge before scanning can be requested.
        </p>
        <form className="assessment-form" onSubmit={(event) => void handleSubmitWebsite(event)}>
          <label className="twin-field">
            <span>Website URL</span>
            <input
              type="url"
              required
              maxLength={2048}
              placeholder="https://your-controlled-domain.example"
              value={websiteUrl}
              onChange={(event) => setWebsiteUrl(event.target.value)}
            />
          </label>
          <button type="submit" className="primary-button" disabled={busy}>
            {busy ? "Submitting…" : "Add website"}
          </button>
        </form>
      </div>

      <div className="workspace-card">
        <div className="workspace-card-header">
          <div>
            <p className="eyebrow">STEP 2</p>
            <h2>Verify website ownership</h2>
          </div>
        </div>
        {websites.length === 0 ? (
          <p className="workspace-card-copy">
            No websites are registered yet. Add a website above to begin.
          </p>
        ) : (
          <div className="assessment-list">
            {websites.map((website) => (
              <article className="assessment-row" key={website.id}>
                <div className="assessment-row-heading">
                  <div>
                    <strong>{website.domain}</strong>
                    <span>
                      {website.verified_at
                        ? `Verified ${new Date(website.verified_at).toLocaleString()}`
                        : `Challenge ${website.challenge_status ?? website.status}`}
                    </span>
                  </div>
                  <span className={`execution-status status-${website.status}`}>
                    {website.status}
                  </span>
                </div>
                {website.status !== "verified" && (
                  <div className="assessment-actions">
                    <button
                      type="button"
                      className="secondary-button"
                      disabled={busy}
                      onClick={() => void handleGetInstructions(website.id)}
                    >
                      Show DNS TXT instructions
                    </button>
                    <button
                      type="button"
                      className="secondary-button"
                      disabled={busy}
                      onClick={() => void handleVerifyWebsite(website.id)}
                    >
                      Check DNS record
                    </button>
                    {(website.status === "expired" ||
                      website.status === "failed") && (
                      <button
                        type="button"
                        className="secondary-button"
                        disabled={busy}
                        onClick={() => void handleResendChallenge(website.id)}
                      >
                        Request a new challenge
                      </button>
                    )}
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
        {instructions && (
          <div className="verification-instructions" role="region" aria-label="DNS verification instructions">
            <h3>Publish this DNS TXT record</h3>
            <dl>
              <div>
                <dt>Record name</dt>
                <dd>{instructions.record_name}</dd>
              </div>
              <div>
                <dt>Record type</dt>
                <dd>{instructions.record_type}</dd>
              </div>
              <div>
                <dt>Record value</dt>
                <dd className="verification-token">{instructions.record_value}</dd>
              </div>
              <div>
                <dt>Expires</dt>
                <dd>{new Date(instructions.expires_at).toLocaleString()}</dd>
              </div>
            </dl>
            <p className="workspace-card-copy">
              This challenge value is shown only in this authorized session.
              Publish it exactly, wait for DNS propagation, then check the
              record.
            </p>
          </div>
        )}
      </div>

      <div className="workspace-card">
        <p className="eyebrow">STEP 3</p>
        <h2>Request and monitor assessments</h2>
        <p className="workspace-card-copy">
          Assessments use TLS handshakes only on port 443. They do not send HTTP
          requests, crawl pages, or modify the target. Requests remain subject
          to current verified ownership checks.
        </p>
        {websites.some((website) => website.status === "verified") ? (
          <div className="assessment-create-row">
            <label className="twin-field">
              <span>Verified website</span>
              <select
                value={
                    selectedVerifiedWebsiteId
                }
                onChange={(event) => setSelectedWebsiteId(event.target.value)}
              >
                {websites
                  .filter((website) => website.status === "verified")
                  .map((website) => (
                    <option key={website.id} value={website.id}>
                      {website.domain}
                    </option>
                  ))}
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
              I am authorized to request this TLS assessment for the selected
              website.
            </label>
            <button
              type="button"
              className="primary-button"
              disabled={busy || !assessmentAuthorized}
              onClick={() =>
                void handleCreateAssessment(selectedVerifiedWebsiteId)
              }
            >
              {busy ? "Submitting…" : "Start TLS assessment"}
            </button>
          </div>
        ) : (
          <p className="workspace-card-copy">
            Verify ownership of a website before requesting an assessment.
          </p>
        )}
        {assessments.length === 0 ? (
          <p className="workspace-card-copy">
            No assessment requests yet. A report is generated only from
            persisted scanner observations.
          </p>
        ) : (
          <div className="assessment-list">
            {assessments.map((assessment) => {
              const website = websites.find(
                (item) => item.id === assessment.website_id,
              );
              return (
                <article className="assessment-row" key={assessment.id}>
                  <div className="assessment-row-heading">
                    <div>
                      <strong>{website?.domain ?? "Website unavailable"}</strong>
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
                  {assessment.status === "completed" && (
                    <button
                      type="button"
                      className="secondary-button"
                      disabled={busy}
                      onClick={() => void handleViewReport(assessment.id)}
                    >
                      View evidence-backed report
                    </button>
                  )}
                  {isActiveAssessment(assessment.status) && (
                    <p className="workspace-card-copy" role="status">
                      The assessment worker is processing this request. Status
                      refreshes automatically.
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </div>

      <LocalLabAssessment
        isAdministrator={isAdministrator}
        onSessionExpired={onSessionExpired}
      />

      {report && reportAssessmentId && (
        <AssessmentReportView report={report} />
      )}
    </section>
  );
}

function AssessmentReportView({ report }: { report: AssessmentReport }) {
  return (
    <section className="workspace-card assessment-report" aria-label="Assessment report">
      <p className="eyebrow">PERSISTED ASSESSMENT REPORT</p>
      <h2>Cryptographic inventory and findings</h2>
      <p className="workspace-card-copy">
        Assessment {report.summary.assessment_id.slice(0, 8)} ·{" "}
        {report.summary.observation_count} observations ·{" "}
        {report.summary.component_count} CBOM components ·{" "}
        {report.summary.post_quantum_risk_count} post-quantum risks ·{" "}
        {report.summary.conventional_finding_count} conventional findings
      </p>
      <p className="assessment-notice">
        Inventory is partial and limited to observed TLS evidence. CycloneDX
        schema validation has not been performed.
      </p>

      <h3>TLS negotiation observations</h3>
      {report.cbom.tls_negotiations.length === 0 ? (
        <p className="workspace-card-copy">
          No TLS negotiation observations were persisted.
        </p>
      ) : (
        <ul className="report-list">
          {report.cbom.tls_negotiations.map((negotiation, index) => (
            <li
              key={`${negotiation.attempted_tls_version ?? "unknown"}-${index}`}
            >
              Attempted {negotiation.attempted_tls_version ?? "unknown"} ·
              negotiated{" "}
              {negotiation.negotiated_tls_version ?? "none"} ·{" "}
              {negotiation.handshake_succeeded === null
                ? "result unavailable"
                : negotiation.handshake_succeeded
                  ? "handshake succeeded"
                  : "handshake failed"}
              {negotiation.failure_code
                ? ` · ${negotiation.failure_code}`
                : ""}
            </li>
          ))}
        </ul>
      )}

      <h3>Observed cryptographic components</h3>
      {report.cbom.components.length === 0 ? (
        <p className="workspace-card-copy">
          No cryptographic components could be classified from the persisted
          observations. Unknown roles are not inferred.
        </p>
      ) : (
        <div className="assessment-list">
          {report.cbom.components.map((component) => (
            <article className="measurement-card" key={component.bom_ref}>
              <strong>{component.name}</strong>
              <p>
                {component.algorithm ?? component.public_key_algorithm ?? "Algorithm unknown"} ·{" "}
                {component.cryptographic_role.replace(/_/g, " ")} ·{" "}
                {component.verification_status}
              </p>
              <small>
                Evidence references:
              </small>
              <ul className="report-list">
                {component.evidence.map((evidence) => (
                  <li key={evidence.observation_id}>
                    {evidence.observation_type} · observation{" "}
                    {evidence.observation_id} · {evidence.verification_status} ·
                    SHA-256 {evidence.evidence_sha256}
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      )}

      <FindingGroup
        title="Post-quantum risk assessment"
        findings={report.post_quantum_risks}
      />
      <FindingGroup
        title="Conventional TLS findings"
        findings={report.conventional_findings}
      />

      <h3>Recommendations and limitations</h3>
      <ul className="report-list">
        {report.recommendations.map((item, index) => (
          <li key={`${index}-${item}`}>{item}</li>
        ))}
        {report.scope_limitations.map((item, index) => (
          <li key={`limitation-${index}-${item}`}>{item}</li>
        ))}
      </ul>
    </section>
  );
}

function FindingGroup({
  title,
  findings,
}: {
  title: string;
  findings: AssessmentReport["post_quantum_risks"];
}) {
  return (
    <>
      <h3>{title}</h3>
      {findings.length === 0 ? (
        <p className="workspace-card-copy">
          No findings of this category were generated from the available
          evidence.
        </p>
      ) : (
        <div className="assessment-list">
          {findings.map((finding) => (
            <article className="measurement-card" key={finding.id}>
              <div className="assessment-row-heading">
                <strong>{finding.title}</strong>
                <span className={`execution-status status-${finding.severity}`}>
                  {finding.severity}
                </span>
              </div>
              <p>{finding.description}</p>
              <small>
                Confidence {finding.confidence.toFixed(2)} ·{" "}
                {finding.technical_rationale}
              </small>
              <p>
                <strong>Recommendation:</strong> {finding.recommendation}
              </p>
              <details>
                <summary>Evidence references ({finding.evidence.length})</summary>
                <ul className="report-list">
                  {finding.evidence.map((evidence) => (
                    <li key={evidence.observation_id}>
                      {evidence.observation_type} · observation{" "}
                      {evidence.observation_id} ·{" "}
                      {evidence.verification_status} · SHA-256{" "}
                      {evidence.evidence_sha256}
                    </li>
                  ))}
                </ul>
              </details>
            </article>
          ))}
        </div>
      )}
    </>
  );
}
