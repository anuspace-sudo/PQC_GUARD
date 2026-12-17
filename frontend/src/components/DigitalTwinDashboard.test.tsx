import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  approvePqcMigrationPackage,
  createDigitalTwin,
  fetchBenchmarkExecutions,
  fetchBenchmarkProfiles,
  fetchAssessments,
  fetchDigitalTwin,
  fetchDigitalTwins,
  fetchPqcMigrationPackages,
  fetchPqcSimulations,
  uploadDigitalTwinInput,
  type AssessmentStatus,
  type BenchmarkProfile,
  type DigitalTwinListItem,
  type DigitalTwinResponse,
  type PqcMigrationPackage,
  type PqcSimulation,
} from "../lib/api";
import { DigitalTwinDashboard } from "./DigitalTwinDashboard";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return {
    ...actual,
    approvePqcMigrationPackage: vi.fn(),
    createDigitalTwin: vi.fn(),
    fetchBenchmarkExecutions: vi.fn(),
    fetchBenchmarkProfiles: vi.fn(),
    fetchAssessments: vi.fn(),
    fetchDigitalTwin: vi.fn(),
    fetchDigitalTwins: vi.fn(),
    fetchPqcMigrationPackages: vi.fn(),
    fetchPqcSimulations: vi.fn(),
    uploadDigitalTwinInput: vi.fn(),
  };
});

const twinId = "twin-123";
const simulationId = "simulation-456";
const recommendationId = "recommendation-789";

const twinList: DigitalTwinListItem[] = [
  {
    id: twinId,
    assessment_id: "assessment-123",
    status: "partial",
    version: 1,
    component_count: 1,
    created_at: "2026-12-17T00:00:00Z",
  },
];

const twin: DigitalTwinResponse = {
  id: twinId,
  assessment_id: "assessment-123",
  status: "partial",
  version: 1,
  created_at: "2026-12-17T00:00:00Z",
  inventory_complete: false,
  limitations: ["Partial test inventory."],
  components: [
    {
      id: "component-123",
      component_type: "cryptographic",
      name: "TLS certificate key",
      algorithm: "RSA",
      algorithm_family: "RSA",
      cryptographic_role: "digital_signature",
      public_key_algorithm: "RSA",
      signature_algorithm: "RSA-SHA256",
      verification_status: "observed",
      source_kind: "assessment_cbom",
      source_ref: "certificate:abcd",
    },
  ],
  dependencies: [],
};

const profile: BenchmarkProfile = {
  id: "rsa-2048-v1",
  version: "1.0",
  name: "RSA baseline",
  algorithm: "RSA",
  parameters: {},
  operations: [],
  library_versions: {},
  warmup_iterations: 2,
  samples_per_repetition: 10,
  repetitions: 3,
};

const simulation: PqcSimulation = {
  id: simulationId,
  twin_id: twinId,
  source_twin_version: 1,
  profile_version: "1.0",
  status: "completed",
  failure_code: null,
  environment: null,
  runner_image_digest: null,
  created_at: "2026-12-17T00:00:00Z",
  started_at: "2026-12-17T00:00:01Z",
  completed_at: "2026-12-17T00:01:00Z",
  benchmark_executions: [],
  recommendations: [
    {
      id: recommendationId,
      component_id: "component-123",
      original_algorithm: "RSA",
      original_role: "digital_signature",
      proposed_algorithm: "ML-DSA-65",
      parameter_set: "ML-DSA-65",
      confidence: 0.9,
      supported_by_evidence: true,
      evidence: { source_ref: "certificate:abcd" },
      compatibility_considerations: ["Review peer compatibility."],
    },
  ],
  comparisons: [],
  impact_report: {
    report_version: "1.0",
    findings: { comparison_count: 1, limitations: [] },
    created_at: "2026-12-17T00:01:00Z",
  },
};

const migrationPackage: PqcMigrationPackage = {
  id: "package-abc",
  twin_id: twinId,
  simulation_run_id: simulationId,
  approved_by_user_id: "owner-123",
  source_twin_version: 1,
  simulation_profile_version: "1.0",
  package_version: "1.0",
  approval_policy_version: "pqc-migration-package-v1",
  change_set: [
    {
      recommendation_id: recommendationId,
      component_id: "component-123",
      component_name: "TLS certificate key",
      source_ref: "certificate:abcd",
      original_algorithm: "RSA",
      original_role: "digital_signature",
      target_algorithm: "ML-DSA-65",
      parameter_set: "ML-DSA-65",
      confidence: 0.9,
      evidence: { source_ref: "certificate:abcd" },
      compatibility_considerations: ["Review peer compatibility."],
    },
  ],
  evidence_snapshot: {},
  manifest_sha256: "a".repeat(64),
  approved_at: "2026-12-17T00:02:00Z",
  execution_status: "not_configured",
  backup_status: "not_created",
  rollback_status: "unavailable",
};

describe("Digital Twin migration package approval", () => {
  afterEach(cleanup);

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchDigitalTwins).mockResolvedValue(twinList);
    vi.mocked(fetchBenchmarkProfiles).mockResolvedValue([profile]);
    vi.mocked(fetchAssessments).mockResolvedValue([]);
    vi.mocked(fetchDigitalTwin).mockResolvedValue(twin);
    vi.mocked(fetchBenchmarkExecutions).mockResolvedValue([]);
    vi.mocked(fetchPqcSimulations).mockResolvedValue([simulation]);
    vi.mocked(fetchPqcMigrationPackages).mockResolvedValue([]);
    vi.mocked(approvePqcMigrationPackage).mockResolvedValue(migrationPackage);
    vi.mocked(createDigitalTwin).mockResolvedValue(twin);
    vi.mocked(uploadDigitalTwinInput).mockResolvedValue({
      ...twin,
      version: 2,
    });
  });

  it("submits only selected recommendations after explicit owner approval", async () => {
    render(<DigitalTwinDashboard onSessionExpired={vi.fn()} />);

    await screen.findByRole("heading", {
      name: "Review supported recommendations",
    });
    expect(
      screen.getByText(/No configuration is backed up, changed, verified/),
    ).toBeTruthy();

    const approveButton = screen.getByRole("button", {
      name: "Create approved package",
    });
    expect(approveButton instanceof HTMLButtonElement).toBe(true);
    if (!(approveButton instanceof HTMLButtonElement)) {
      throw new Error("Expected package approval button");
    }
    expect(approveButton.disabled).toBe(true);

    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /TLS certificate key.*RSA.*ML-DSA-65/,
      }),
    );
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I approve creating an immutable package/,
      }),
    );
    fireEvent.click(approveButton);

    await waitFor(() =>
      expect(approvePqcMigrationPackage).toHaveBeenCalledWith(
        twinId,
        simulationId,
        [recommendationId],
      ),
    );
    expect(await screen.findByText(/Approved package package-/)).toBeTruthy();
    expect(screen.getByText(/execution not_configured/)).toBeTruthy();
  });

  it("creates a Twin only after selecting an eligible assessment and confirming consent", async () => {
    const assessment: AssessmentStatus = {
      id: "assessment-123",
      website_id: "website-123",
      scope: "tls",
      status: "completed",
      cbom_schema_version: 1,
      created_at: "2026-12-17T00:00:00Z",
      started_at: "2026-12-17T00:00:01Z",
      completed_at: "2026-12-17T00:01:00Z",
      failure_code: null,
    };
    vi.mocked(fetchDigitalTwins).mockResolvedValue([]);
    vi.mocked(fetchAssessments).mockResolvedValue([assessment]);

    render(<DigitalTwinDashboard onSessionExpired={vi.fn()} />);

    await screen.findByRole("heading", { name: "Create a Digital Twin" });
    const createButton = screen.getByRole("button", {
      name: "Create Digital Twin",
    });
    expect((createButton as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I authorize creation of a partial Digital Twin/,
      }),
    );
    fireEvent.click(createButton);

    await waitFor(() =>
      expect(createDigitalTwin).toHaveBeenCalledWith("assessment-123"),
    );
    expect((await screen.findAllByText("TLS certificate key")).length).toBeGreaterThan(0);
  });

  it("requires explicit consent before uploading a validated source archive", async () => {
    vi.mocked(fetchDigitalTwins).mockResolvedValue(twinList);
    const archive = new File(["{}"], "manifest.zip", {
      type: "application/zip",
    });

    const { container } = render(
      <DigitalTwinDashboard onSessionExpired={vi.fn()} />,
    );

    await waitFor(() =>
      expect(
        container.querySelector("#digital-twin-source-archive"),
      ).not.toBeNull(),
    );
    const fileInput = container.querySelector<HTMLInputElement>(
      "#digital-twin-source-archive",
    );
    if (!fileInput) throw new Error("Source archive input is missing.");
    fireEvent.change(fileInput, { target: { files: [archive] } });
    const uploadButton = screen.getByRole("button", {
      name: "Validate and add archive",
    });
    expect((uploadButton as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: /I am authorized to upload this archive for parsing/,
      }),
    );
    fireEvent.click(uploadButton);

    await waitFor(() =>
      expect(uploadDigitalTwinInput).toHaveBeenCalledWith(
        twinId,
        archive,
        true,
      ),
    );
  });
});
