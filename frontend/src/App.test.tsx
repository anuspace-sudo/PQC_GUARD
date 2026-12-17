import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  fetchAssessments,
  fetchBenchmarkProfiles,
  fetchCurrentUser,
  fetchDigitalTwins,
  fetchHealth,
  fetchLocalLabAssessments,
  fetchLocalLabTargets,
  type UserResponse,
} from "./lib/api";
import App from "./App";

vi.mock("./lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./lib/api")>();
  return {
    ...actual,
    fetchAssessments: vi.fn(),
    fetchBenchmarkProfiles: vi.fn(),
    fetchCurrentUser: vi.fn(),
    fetchDigitalTwins: vi.fn(),
    fetchHealth: vi.fn(),
    fetchLocalLabAssessments: vi.fn(),
    fetchLocalLabTargets: vi.fn(),
  };
});

const activeUser: UserResponse = {
  id: "user-123",
  email: "member@example.org",
  role: "member",
  status: "active",
};

const administrator: UserResponse = {
  ...activeUser,
  role: "administrator",
};

describe("workspace overview navigation", () => {
  afterEach(cleanup);

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchCurrentUser).mockResolvedValue(activeUser);
    vi.mocked(fetchHealth).mockResolvedValue({
      status: "ok",
      checks: { application: "ok", postgres: "ok", redis: "ok" },
    });
    vi.mocked(fetchDigitalTwins).mockResolvedValue([]);
    vi.mocked(fetchBenchmarkProfiles).mockResolvedValue([]);
    vi.mocked(fetchAssessments).mockResolvedValue([]);
    vi.mocked(fetchLocalLabAssessments).mockResolvedValue([]);
    vi.mocked(fetchLocalLabTargets).mockResolvedValue([]);
  });

  it("shows all three product modules and routes migration review to Twins", async () => {
    render(<App />);

    await screen.findByRole("heading", { name: "Good to see you." });
    expect(
      await screen.findByText("Worker availability is not checked."),
    ).toBeTruthy();
    expect(
      screen.getByRole("heading", { name: "Verify and assess a website" }),
    ).toBeTruthy();
    expect(
      screen.getByRole("heading", { name: "Digital Twin benchmarking" }),
    ).toBeTruthy();
    expect(
      screen.getByRole("heading", {
        name: "Review migration recommendations",
      }),
    ).toBeTruthy();
    expect(
      screen.getByText(/Packages do not back up, change, deploy, verify, or roll back/),
    ).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: "Review migration packages" }),
    );
    await screen.findByRole("heading", { name: "Digital Twin benchmarks" });
    expect(
      await screen.findByText("No Digital Twin is available"),
    ).toBeTruthy();
  });

  it("shows Local Lab only to administrators and opens its existing assessment panel", async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(administrator);
    render(<App />);

    await screen.findByRole("heading", { name: "Good to see you." });
    const localLabNavigation = screen.getAllByRole("button", {
      name: /Local Lab Assessment/,
    });
    expect(localLabNavigation).toHaveLength(2);

    fireEvent.click(localLabNavigation[0]);

    expect(
      await screen.findByRole("heading", { name: "Local Lab Assessment" }),
    ).toBeTruthy();
    expect(fetchLocalLabTargets).toHaveBeenCalledOnce();
    expect(fetchLocalLabAssessments).toHaveBeenCalledOnce();
  });

  it("does not show or load Local Lab for members", async () => {
    render(<App />);

    await screen.findByRole("heading", { name: "Good to see you." });

    expect(
      screen.queryByRole("button", { name: /Local Lab Assessment/ }),
    ).toBeNull();
    expect(fetchLocalLabTargets).not.toHaveBeenCalled();
    expect(fetchLocalLabAssessments).not.toHaveBeenCalled();
  });
});
