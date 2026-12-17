import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createLocalLabAssessment,
  fetchLocalLabAssessment,
  fetchLocalLabAssessments,
  fetchLocalLabTargets,
  registerLocalLabTarget,
  type LocalLabAssessment,
  type LocalLabTarget,
} from "../lib/api";
import { LocalLabAssessment as LocalLabAssessmentPanel } from "./LocalLabAssessment";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return {
    ...actual,
    createLocalLabAssessment: vi.fn(),
    fetchLocalLabAssessment: vi.fn(),
    fetchLocalLabAssessments: vi.fn(),
    fetchLocalLabTargets: vi.fn(),
    registerLocalLabTarget: vi.fn(),
  };
});

const target: LocalLabTarget = {
  id: "local-target-1",
  target_type: "juice_shop",
  label: "OWASP Juice Shop",
  created_at: "2026-04-10T12:00:00Z",
};

const assessment: LocalLabAssessment = {
  id: "local-assessment-1",
  target_id: target.id,
  status: "completed",
  result: {
    target_label: "OWASP Juice Shop",
    protocol: "http",
    connectivity: "reachable",
    http_status_code: 200,
    response_header_bytes_observed: 128,
    response_body_read: false,
    redirect_observed: false,
    security_headers: {
      "content-security-policy": "present",
      "referrer-policy": "missing",
      "x-content-type-options": "present",
      "x-frame-options": "missing",
    },
    tls_assessment: "not_assessed",
    cryptographic_inventory: "not_performed",
    pqc_compatibility: "not_assessed",
    limitations: ["HTTPS and TLS are not assessed for this HTTP-only target."],
  },
  failure_code: null,
  started_at: "2026-04-10T12:00:00Z",
  completed_at: "2026-04-10T12:00:01Z",
  created_at: "2026-04-10T12:00:00Z",
};

describe("Local Lab Assessment panel", () => {
  afterEach(cleanup);

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchLocalLabTargets).mockResolvedValue([]);
    vi.mocked(fetchLocalLabAssessments).mockResolvedValue([]);
    vi.mocked(registerLocalLabTarget).mockResolvedValue(target);
    vi.mocked(createLocalLabAssessment).mockResolvedValue(assessment);
    vi.mocked(fetchLocalLabAssessment).mockResolvedValue(assessment);
  });

  it("registers the fixed target, requires explicit consent, and shows persisted HTTP-only results", async () => {
    render(
      <LocalLabAssessmentPanel
        isAdministrator
        onSessionExpired={vi.fn()}
      />,
    );

    await screen.findByRole("heading", { name: "Local Lab Assessment" });
    expect(screen.getByRole("option", { name: /OWASP Juice Shop/ })).toBeTruthy();

    const registerCheckbox = screen.getByRole("checkbox", {
      name: /authorized by the lab owner to register/,
    });
    const registerButton = screen.getByRole("button", {
      name: "Register Juice Shop target",
    });
    expect(registerButton).toHaveProperty("disabled", true);
    fireEvent.click(registerCheckbox);
    fireEvent.click(registerButton);

    const assessCheckbox = await screen.findByRole("checkbox", {
      name: /explicitly authorize a bounded HTTP connectivity/,
    });
    fireEvent.click(assessCheckbox);
    fireEvent.click(
      screen.getByRole("button", { name: "Start local lab assessment" }),
    );

    expect(await screen.findByText(/Connectivity: reachable · HTTP 200/)).toBeTruthy();
    expect(screen.getByText(/TLS: not assessed/)).toBeTruthy();
    expect(screen.getByText(/cryptographic inventory: not performed/i)).toBeTruthy();
    expect(createLocalLabAssessment).toHaveBeenCalledWith(target.id);

    fireEvent.click(
      screen.getByRole("button", { name: "View persisted LOCAL LAB result" }),
    );
    expect(fetchLocalLabAssessment).toHaveBeenCalledWith(assessment.id);
  });

  it("does not render local target controls for non-administrators", () => {
    render(
      <LocalLabAssessmentPanel
        isAdministrator={false}
        onSessionExpired={vi.fn()}
      />,
    );

    expect(screen.queryByRole("heading", { name: "Local Lab Assessment" })).toBeNull();
    expect(fetchLocalLabTargets).not.toHaveBeenCalled();
  });
});
