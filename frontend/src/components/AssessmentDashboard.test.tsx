import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createAssessment,
  fetchAssessmentReport,
  fetchAssessments,
  fetchWebsiteVerificationInstructions,
  fetchWebsites,
  submitWebsite,
  verifyWebsite,
  type AssessmentReport,
  type AssessmentStatus,
  type WebsiteStatus,
} from "../lib/api";
import { AssessmentDashboard } from "./AssessmentDashboard";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return {
    ...actual,
    createAssessment: vi.fn(),
    fetchAssessmentReport: vi.fn(),
    fetchAssessments: vi.fn(),
    fetchWebsiteVerificationInstructions: vi.fn(),
    fetchWebsites: vi.fn(),
    submitWebsite: vi.fn(),
    verifyWebsite: vi.fn(),
  };
});

const websiteId = "website-123";
const assessmentId = "assessment-456";

const pendingWebsite: WebsiteStatus = {
  id: websiteId,
  domain: "controlled.example",
  status: "pending",
  challenge_status: "pending",
  verification_expires_at: "2026-12-17T01:00:00Z",
  attempts: 0,
  verified_at: null,
};

const completedAssessment: AssessmentStatus = {
  id: assessmentId,
  website_id: websiteId,
  scope: "tls",
  status: "completed",
  cbom_schema_version: 1,
  created_at: "2026-12-17T00:00:00Z",
  started_at: "2026-12-17T00:00:01Z",
  completed_at: "2026-12-17T00:01:00Z",
  failure_code: null,
};

const report: AssessmentReport = {
  summary: {
    assessment_id: assessmentId,
    status: "completed",
    scope: "tls",
    created_at: "2026-12-17T00:00:00Z",
    completed_at: "2026-12-17T00:01:00Z",
    observation_count: 2,
    component_count: 1,
    post_quantum_risk_count: 1,
    conventional_finding_count: 0,
  },
  cbom: {
    inventory_complete: false,
    components: [
      {
        bom_ref: "certificate:rsa",
        name: "RSA certificate key",
        algorithm: "RSA-2048",
        algorithm_family: "public_key",
        cryptographic_role: "certificate_public_key",
        public_key_algorithm: "RSA",
        key_size_bits: 2048,
        signature_algorithm: "sha256WithRSAEncryption",
        tls_version: null,
        cipher_suite: null,
        confidence: 1,
        verification_status: "verified",
        evidence: [
          {
            observation_id: "observation-1",
            observation_type: "certificate",
            observed_at: "2026-12-17T00:01:00Z",
            source: "tls_scanner",
            evidence_sha256: "a".repeat(64),
            verification_status: "verified",
          },
        ],
      },
    ],
    tls_negotiations: [],
  },
  post_quantum_risks: [],
  conventional_findings: [],
  recommendations: ["Review certificate key migration options."],
  scope_limitations: ["The inventory covers observed TLS evidence only."],
};

describe("website assessment workflow", () => {
  afterEach(cleanup);

  let websiteState: WebsiteStatus | null;
  let assessmentState: AssessmentStatus[];

  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("crypto", { randomUUID: () => "idempotency-key-123" });
    websiteState = null;
    assessmentState = [];
    vi.mocked(fetchWebsites).mockImplementation(async () =>
      websiteState ? [websiteState] : [],
    );
    vi.mocked(fetchAssessments).mockImplementation(async () => assessmentState);
    vi.mocked(submitWebsite).mockImplementation(async () => {
      websiteState = pendingWebsite;
      return pendingWebsite;
    });
    vi.mocked(fetchWebsiteVerificationInstructions).mockResolvedValue({
      website_id: websiteId,
      domain: "controlled.example",
      record_name: "_pqcguard-verification.controlled.example",
      record_type: "TXT",
      record_value: "pqcguard-verification=temporary-challenge",
      expires_at: "2026-12-17T01:00:00Z",
    });
    vi.mocked(verifyWebsite).mockImplementation(async () => {
      websiteState = {
        ...pendingWebsite,
        status: "verified",
        challenge_status: "verified",
        verified_at: "2026-12-17T00:02:00Z",
      };
      return {
        website_id: websiteId,
        domain: "controlled.example",
        status: "verified",
        challenge_status: "verified",
        verified: true,
        attempts: 1,
        verified_at: "2026-12-17T00:02:00Z",
      };
    });
    vi.mocked(createAssessment).mockImplementation(async () => {
      assessmentState = [completedAssessment];
      return completedAssessment;
    });
    vi.mocked(fetchAssessmentReport).mockResolvedValue(report);
  });

  it("connects website registration, DNS verification, assessment and persisted report", async () => {
    render(<AssessmentDashboard onSessionExpired={vi.fn()} />);

    await screen.findByText(/No websites are registered yet/);
    fireEvent.change(screen.getByLabelText("Website URL"), {
      target: { value: "https://controlled.example" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add website" }));
    await screen.findByText("controlled.example");
    expect(submitWebsite).toHaveBeenCalledWith(
      "https://controlled.example",
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Show DNS TXT instructions" }),
    );
    expect(
      await screen.findByText("_pqcguard-verification.controlled.example"),
    ).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Check DNS record" }));
    await screen.findByText(/DNS ownership verified/);
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I am authorized to request this TLS assessment/,
      }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Start TLS assessment" }),
    );

    await screen.findByRole("button", {
      name: "View evidence-backed report",
    });
    await waitFor(() =>
      expect(createAssessment).toHaveBeenCalledWith(
        websiteId,
        "idempotency-key-123",
      ),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "View evidence-backed report" }),
    );

    expect(
      await screen.findByRole("heading", {
        name: "Cryptographic inventory and findings",
      }),
    ).toBeTruthy();
    expect(screen.getByText("RSA certificate key")).toBeTruthy();
    expect(screen.getByText(/2 observations/)).toBeTruthy();
  });
});
