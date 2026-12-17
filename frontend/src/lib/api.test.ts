import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createAssessment,
  uploadDigitalTwinInput,
} from "./api";

function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

describe("API mutation security headers", () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends the assessment idempotency key and CSRF token", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse({ csrf_token: "csrf-test-token" }))
      .mockResolvedValueOnce(jsonResponse({ id: "assessment-1" }));

    await createAssessment("website-1", "request-key-123");

    const [, options] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(options.headers).toMatchObject({
      "Idempotency-Key": "request-key-123",
      "X-CSRF-Token": "csrf-test-token",
      "Content-Type": "application/json",
    });
  });

  it("requires explicit consent and sends the archive authorization header", async () => {
    const archive = new File(["{}"], "manifest.zip", {
      type: "application/zip",
    });
    await expect(
      uploadDigitalTwinInput("twin-1", archive, false),
    ).rejects.toThrow("Confirm source-input authorization before uploading.");
    expect(fetchMock).not.toHaveBeenCalled();

    fetchMock
      .mockResolvedValueOnce(jsonResponse({ csrf_token: "csrf-test-token" }))
      .mockResolvedValueOnce(jsonResponse({ id: "twin-1" }));
    await uploadDigitalTwinInput("twin-1", archive, true);

    const [, options] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(options.headers).toMatchObject({
      "Content-Type": "application/zip",
      "X-Input-Filename": "manifest.zip",
      "X-Source-Input-Authorization": "confirmed",
      "X-CSRF-Token": "csrf-test-token",
    });
    expect(options.body).toBe(archive);
  });
});
