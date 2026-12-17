import { useState, type FormEvent } from "react";
import { ApiError, login, registerAccount, type UserResponse } from "../lib/api";

type AuthMode = "login" | "register";

interface AuthScreenProps {
  onAuthenticated: (user: UserResponse) => void;
  initialNotice?: string | null;
}

function validationMessage(error: ApiError, field: "email" | "password") {
  for (const issue of error.validationIssues) {
    if (!issue.loc.includes(field)) continue;
    if (issue.type === "string_too_short" && field === "password") {
      return "Use at least 12 characters.";
    }
    if (issue.type === "string_too_long" && field === "password") {
      return "Use no more than 128 characters.";
    }
    if (field === "email") {
      return "Enter a valid email address.";
    }
    if (issue.type === "value_error") {
      return "Choose a non-blank password.";
    }
  }
  return undefined;
}

function safeErrorMessage(error: unknown) {
  return error instanceof ApiError
    ? error.message
    : "We couldn't reach the service. Check your connection and try again.";
}

export function AuthScreen({
  onAuthenticated,
  initialNotice = null,
}: AuthScreenProps) {
  const [mode, setMode] = useState<AuthMode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(initialNotice);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<
    Partial<Record<"email" | "password", string>>
  >({});

  function changeMode(nextMode: AuthMode) {
    setMode(nextMode);
    setNotice(null);
    setError(null);
    setFieldErrors({});
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    setError(null);
    setFieldErrors({});

    const cleanEmail = email.trim();
    const nextFieldErrors: Partial<Record<"email" | "password", string>> = {};
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      nextFieldErrors.email = "Enter a valid email address.";
    }
    if (mode === "register") {
      if (!password.trim()) {
        nextFieldErrors.password = "Choose a non-blank password.";
      } else if (password.length < 12) {
        nextFieldErrors.password = "Use at least 12 characters.";
      } else if (password.length > 128) {
        nextFieldErrors.password = "Use no more than 128 characters.";
      }
    } else if (!password || password.length > 128) {
      nextFieldErrors.password = "Enter a password up to 128 characters.";
    }

    if (Object.keys(nextFieldErrors).length > 0) {
      setFieldErrors(nextFieldErrors);
      return;
    }

    setBusy(true);
    try {
      if (mode === "register") {
        await registerAccount(cleanEmail, password);
        setPassword("");
        setNotice(
          "If eligible, the account request will be processed. New accounts require administrator approval before sign-in.",
        );
      } else {
        onAuthenticated(await login(cleanEmail, password));
      }
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 422) {
        const backendFieldErrors: Partial<
          Record<"email" | "password", string>
        > = {};
        for (const field of ["email", "password"] as const) {
          const message = validationMessage(reason, field);
          if (message) backendFieldErrors[field] = message;
        }
        if (Object.keys(backendFieldErrors).length > 0) {
          setFieldErrors(backendFieldErrors);
        } else {
          setError(reason.message);
        }
      } else {
        setError(safeErrorMessage(reason));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-frame">
        <header className="auth-brand">
          <BrandMark />
          <div>
            <p className="brand-name">PQC Guard</p>
            <p className="brand-caption">CRYPTO READINESS PLATFORM</p>
          </div>
        </header>

        <div className="auth-grid">
          <section className="auth-intro">
            <p className="eyebrow">IDENTITY &amp; ACCESS</p>
            <h1>Secure access to your readiness workspace.</h1>
            <p className="auth-description">
              A controlled space for your organization&apos;s post-quantum
              readiness journey.
            </p>

            <div className="trust-list" aria-label="Account security details">
              <TrustItem
                title="Protected session"
                detail="Authentication is held in a secure, HttpOnly cookie."
              />
              <TrustItem
                title="Administrator approval"
                detail="New account requests are reviewed before access is enabled."
              />
              <TrustItem
                title="Role-aware access"
                detail="Workspace permissions are checked by the service."
              />
            </div>
          </section>

          <section className="auth-card" aria-labelledby="auth-title">
            <div className="auth-card-heading">
              <div>
                <p className="eyebrow">WELCOME</p>
                <h2 id="auth-title">
                  {mode === "login" ? "Sign in" : "Request an account"}
                </h2>
              </div>
              <span className="secure-label">
                <LockIcon />
                Secure
              </span>
            </div>

            <div className="auth-tabs" role="tablist" aria-label="Account access">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "login"}
                className={mode === "login" ? "auth-tab active" : "auth-tab"}
                onClick={() => changeMode("login")}
              >
                Sign in
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "register"}
                className={mode === "register" ? "auth-tab active" : "auth-tab"}
                onClick={() => changeMode("register")}
              >
                Create account
              </button>
            </div>

            {notice && (
              <div className="notice notice-success" role="status">
                <CheckIcon />
                <span>{notice}</span>
              </div>
            )}
            {error && (
              <div className="notice notice-error" role="alert">
                <span className="notice-symbol">!</span>
                <span>{error}</span>
              </div>
            )}

            <form className="auth-form" onSubmit={(event) => void submit(event)}>
              <label className="field-label" htmlFor="auth-email">
                Work email
              </label>
              <input
                id="auth-email"
                name="email"
                className={fieldErrors.email ? "form-input invalid" : "form-input"}
                type="email"
                autoComplete="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                maxLength={320}
                required
                aria-invalid={Boolean(fieldErrors.email)}
                aria-describedby={fieldErrors.email ? "email-error" : undefined}
                placeholder="you@organization.com"
              />
              {fieldErrors.email && (
                <p className="field-error" id="email-error">
                  {fieldErrors.email}
                </p>
              )}

              <div className="password-label-row">
                <label className="field-label" htmlFor="auth-password">
                  Password
                </label>
                {mode === "register" && (
                  <span className="field-hint">12-128 characters</span>
                )}
              </div>
              <input
                id="auth-password"
                name="password"
                className={
                  fieldErrors.password ? "form-input invalid" : "form-input"
                }
                type="password"
                autoComplete={
                  mode === "login" ? "current-password" : "new-password"
                }
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                minLength={mode === "register" ? 12 : undefined}
                maxLength={128}
                required
                aria-invalid={Boolean(fieldErrors.password)}
                aria-describedby={
                  fieldErrors.password ? "password-error" : undefined
                }
                placeholder="Enter your password"
              />
              {fieldErrors.password && (
                <p className="field-error" id="password-error">
                  {fieldErrors.password}
                </p>
              )}

              <button className="primary-button auth-submit" disabled={busy}>
                {busy
                  ? "Please wait..."
                  : mode === "login"
                    ? "Sign in securely"
                    : "Submit account request"}
                {!busy && <ArrowIcon />}
              </button>
            </form>

            {mode === "login" ? (
              <p className="auth-footnote">
                Waiting for approval? New accounts need an administrator to
                activate them before sign-in.
              </p>
            ) : (
              <p className="auth-footnote">
                Account requests are created as pending member accounts. An
                administrator must activate access.
              </p>
            )}
          </section>
        </div>

        <footer className="auth-footer">
          <span>© {new Date().getFullYear()} PQC Guard</span>
          <span>Post-quantum readiness, with care.</span>
        </footer>
      </div>
    </main>
  );
}

export function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 32 32" fill="none">
        <path
          d="M16 3.5 26 7v7.2c0 6.6-4.1 11.6-10 14.3-5.9-2.7-10-7.7-10-14.3V7l10-3.5Z"
          stroke="currentColor"
          strokeWidth="1.7"
        />
        <path
          d="m11.2 15.8 3.2 3.1 6.6-7"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

function TrustItem({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="trust-item">
      <span className="trust-icon">
        <CheckIcon />
      </span>
      <div>
        <p className="trust-title">{title}</p>
        <p className="trust-detail">{detail}</p>
      </div>
    </div>
  );
}

function LockIcon() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <rect
        x="4"
        y="8.5"
        width="12"
        height="8"
        rx="1.5"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <path
        d="M6.5 8.5V6a3.5 3.5 0 0 1 7 0v2.5"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path
        d="m4.5 10.1 3.4 3.4 7.6-7.2"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ArrowIcon() {
  return (
    <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
      <path
        d="M4 10h11m-4-4 4 4-4 4"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
