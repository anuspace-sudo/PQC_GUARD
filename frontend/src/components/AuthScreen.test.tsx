import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { login, registerAccount, type UserResponse } from "../lib/api";
import { AuthScreen } from "./AuthScreen";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return {
    ...actual,
    login: vi.fn(),
    registerAccount: vi.fn(),
  };
});

const authenticatedUser: UserResponse = {
  id: "user-123",
  email: "demo@controlled.example",
  role: "member",
  status: "active",
};

describe("authentication screen", () => {
  afterEach(cleanup);

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(registerAccount).mockResolvedValue({
      detail: "If eligible, the request will be processed.",
    });
    vi.mocked(login).mockResolvedValue(authenticatedUser);
  });

  it("requests a pending account and authenticates only through login", async () => {
    const onAuthenticated = vi.fn();
    render(<AuthScreen onAuthenticated={onAuthenticated} />);

    fireEvent.click(screen.getByRole("tab", { name: "Create account" }));
    fireEvent.change(screen.getByLabelText("Work email"), {
      target: { value: "demo@controlled.example" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "demo passphrase 123" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Submit account request" }),
    );

    expect((await screen.findByRole("status")).textContent).toContain(
      "New accounts require administrator approval before sign-in.",
    );
    expect(registerAccount).toHaveBeenCalledWith(
      "demo@controlled.example",
      "demo passphrase 123",
    );
    expect(onAuthenticated).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("tab", { name: "Sign in" }));
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "demo passphrase 123" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Sign in securely" }),
    );

    await waitFor(() => expect(onAuthenticated).toHaveBeenCalledWith(authenticatedUser));
    expect(login).toHaveBeenCalledWith(
      "demo@controlled.example",
      "demo passphrase 123",
    );
  });
});
