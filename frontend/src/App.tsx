import { useCallback, useEffect, useState } from "react";
import { AssessmentDashboard } from "./components/AssessmentDashboard";
import { AdminUsers } from "./components/AdminUsers";
import { AuthScreen, BrandMark } from "./components/AuthScreen";
import { DigitalTwinDashboard } from "./components/DigitalTwinDashboard";
import { LocalLabAssessment } from "./components/LocalLabAssessment";
import {
  ApiError,
  fetchCurrentUser,
  fetchHealth,
  logout,
  type HealthResponse,
  type UserResponse,
} from "./lib/api";

type AuthPhase = "restoring" | "signed-out" | "signed-in" | "unavailable";
type WorkspaceSection =
  | "overview"
  | "assessments"
  | "digital-twins"
  | "local-lab"
  | "accounts"
  | "account";

function App() {
  const [user, setUser] = useState<UserResponse | null>(null);
  const [authPhase, setAuthPhase] = useState<AuthPhase>("restoring");
  const [section, setSection] = useState<WorkspaceSection>("overview");
  const [authMessage, setAuthMessage] = useState<string | null>(null);
  const [logoutBusy, setLogoutBusy] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const restoreSession = useCallback(async (signal?: AbortSignal) => {
    setAuthPhase("restoring");
    try {
      const currentUser = await fetchCurrentUser(signal);
      if (signal?.aborted) return;
      setUser(currentUser);
      setAuthPhase("signed-in");
      setAuthMessage(null);
    } catch (reason) {
      if (signal?.aborted) return;
      if (reason instanceof ApiError && reason.status === 401) {
        setUser(null);
        setAuthPhase("signed-out");
      } else {
        setAuthPhase("unavailable");
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void restoreSession(controller.signal);
    return () => controller.abort();
  }, [restoreSession]);

  useEffect(() => {
    if (authPhase !== "signed-in") return;
    let active = true;
    const restoreCurrentSession = async () => {
      try {
        const currentUser = await fetchCurrentUser();
        if (active) setUser(currentUser);
      } catch (reason) {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          setUser(null);
          setAuthMessage(
            "Your session has ended. Sign in again to continue.",
          );
          setAuthPhase("signed-out");
        }
      }
    };
    const intervalId = window.setInterval(
      () => void restoreCurrentSession(),
      60_000,
    );
    return () => {
      active = false;
      window.clearInterval(intervalId);
    };
  }, [authPhase]);

  useEffect(() => {
    if (authPhase !== "signed-in") return;
    const controller = new AbortController();
    void fetchHealth(controller.signal)
      .then(setHealth)
      .catch(() => setHealth(null));
    return () => controller.abort();
  }, [authPhase]);

  const expireSession = useCallback(() => {
    setUser(null);
    setAuthPhase("signed-out");
    setAuthMessage("Your session has ended. Sign in again to continue.");
  }, []);

  async function handleLogout() {
    setLogoutBusy(true);
    setLogoutError(null);
    try {
      await logout();
      setUser(null);
      setAuthPhase("signed-out");
      setAuthMessage(null);
      setSection("overview");
    } catch (reason) {
      setLogoutError(
        reason instanceof ApiError
          ? reason.message
          : "We couldn't sign you out. Check your connection and try again.",
      );
    } finally {
      setLogoutBusy(false);
    }
  }

  if (authPhase === "restoring") {
    return (
      <main className="loading-screen" aria-live="polite">
        <BrandMark />
        <p>Restoring your secure session…</p>
      </main>
    );
  }

  if (authPhase === "unavailable") {
    return (
      <main className="loading-screen unavailable-screen">
        <BrandMark />
        <p className="eyebrow">SERVICE CONNECTION</p>
        <h1>Workspace unavailable</h1>
        <p className="section-description">
          We couldn&apos;t verify your session. Your sign-in state has not been
          changed.
        </p>
        <button
          type="button"
          className="primary-button retry-button"
          onClick={() => void restoreSession()}
        >
          Retry connection
        </button>
      </main>
    );
  }

  if (authPhase === "signed-out" || !user) {
    return (
      <AuthScreen
        key={authMessage ?? "signed-out"}
        onAuthenticated={(authenticatedUser) => {
          setUser(authenticatedUser);
          setAuthPhase("signed-in");
          setAuthMessage(null);
        }}
        initialNotice={authMessage}
      />
    );
  }

  return (
    <Workspace
      user={user}
      section={section}
      health={health}
      logoutBusy={logoutBusy}
      logoutError={logoutError}
      onNavigate={setSection}
      onLogout={() => void handleLogout()}
      onSessionExpired={expireSession}
    />
  );
}

interface WorkspaceProps {
  user: UserResponse;
  section: WorkspaceSection;
  health: HealthResponse | null;
  logoutBusy: boolean;
  logoutError: string | null;
  onNavigate: (section: WorkspaceSection) => void;
  onLogout: () => void;
  onSessionExpired: () => void;
}

function Workspace({
  user,
  section,
  health,
  logoutBusy,
  logoutError,
  onNavigate,
  onLogout,
  onSessionExpired,
}: WorkspaceProps) {
  const isAdministrator = user.role === "administrator";
  const visibleSection =
    !isAdministrator && (section === "accounts" || section === "local-lab")
      ? "overview"
      : section;
  const navigation: Array<{
    id: WorkspaceSection;
    label: string;
    icon: string;
  }> = [
    { id: "overview", label: "Overview", icon: "01" },
    { id: "assessments", label: "Websites & assessments", icon: "02" },
    { id: "digital-twins", label: "Digital Twins", icon: "03" },
    ...(isAdministrator
      ? [
          { id: "local-lab" as const, label: "Local Lab Assessment", icon: "04" },
          { id: "accounts" as const, label: "Accounts", icon: "05" },
        ]
      : []),
    { id: "account", label: "My account", icon: isAdministrator ? "06" : "04" },
  ];

  return (
    <div className="workspace">
      <aside className="workspace-sidebar">
        <a
          className="workspace-brand"
          href="/"
          onClick={(event) => {
            event.preventDefault();
            onNavigate("overview");
          }}
          aria-label="PQC Guard overview"
        >
          <BrandMark />
          <span>
            <span className="brand-name">PQC Guard</span>
            <span className="brand-caption">CRYPTO READINESS</span>
          </span>
        </a>

        <div className="workspace-label">WORKSPACE</div>
        <nav className="workspace-nav" aria-label="Workspace navigation">
          {navigation.map((item) => (
            <button
              type="button"
              key={item.id}
              className={
                visibleSection === item.id ? "nav-item selected" : "nav-item"
              }
              aria-current={visibleSection === item.id ? "page" : undefined}
              onClick={() => onNavigate(item.id)}
            >
              <span className="nav-index">{item.icon}</span>
              {item.label}
              {(item.id === "accounts" || item.id === "local-lab") && (
                <span className="nav-admin-tag">ADMIN</span>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-status">
            <span
              className={`service-indicator ${
                health?.status === "ok"
                  ? "is-ok"
                  : health?.status === "degraded"
                    ? "is-warning"
                    : ""
              }`}
            />
            <div>
              <p className="sidebar-status-title">API and data status</p>
              <p className="sidebar-status-detail">
                {health?.status === "ok"
                  ? "API and data services responding"
                  : health?.status === "degraded"
                    ? "An API or data service is degraded"
                    : "Status unavailable"}
              </p>
            </div>
          </div>
          <div className="sidebar-footer">SECURE WORKSPACE</div>
        </div>
      </aside>

      <div className="workspace-main">
        <header className="topbar">
          <div className="mobile-brand">
            <BrandMark />
            <span className="brand-name">PQC Guard</span>
          </div>
          <p className="topbar-context">Cryptographic readiness platform</p>
          <div className="topbar-user">
            <span className="user-role-chip">
              {isAdministrator ? "Administrator" : "Member"}
            </span>
            <span className="topbar-email">{user.email}</span>
            <button
              type="button"
              className="text-button"
              onClick={onLogout}
              disabled={logoutBusy}
            >
              {logoutBusy ? "Signing out…" : "Sign out"}
            </button>
          </div>
        </header>

        <nav className="mobile-nav" aria-label="Workspace navigation">
          {navigation.map((item) => (
            <button
              type="button"
              key={item.id}
              className={visibleSection === item.id ? "mobile-nav-item active" : "mobile-nav-item"}
              aria-current={visibleSection === item.id ? "page" : undefined}
              onClick={() => onNavigate(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <main className="workspace-content">
          {logoutError && (
            <div className="notice notice-error logout-notice" role="alert">
              <span className="notice-symbol">!</span>
              <span>{logoutError}</span>
            </div>
          )}

          {visibleSection === "overview" && (
            <Overview
              user={user}
              health={health}
              onNavigate={onNavigate}
            />
          )}
          {visibleSection === "assessments" && (
            <AssessmentDashboard
              isAdministrator={isAdministrator}
              onSessionExpired={onSessionExpired}
            />
          )}
          {visibleSection === "digital-twins" && (
            <DigitalTwinDashboard onSessionExpired={onSessionExpired} />
          )}
          {visibleSection === "local-lab" && isAdministrator && (
            <LocalLabAssessment
              isAdministrator={isAdministrator}
              onSessionExpired={onSessionExpired}
            />
          )}
          {visibleSection === "account" && <AccountDetails user={user} />}
          {visibleSection === "accounts" && isAdministrator && (
            <AdminUsers onSessionExpired={onSessionExpired} />
          )}
        </main>
      </div>
    </div>
  );
}

function Overview({
  user,
  health,
  onNavigate,
}: {
  user: UserResponse;
  health: HealthResponse | null;
  onNavigate: (section: WorkspaceSection) => void;
}) {
  const isAdministrator = user.role === "administrator";
  return (
    <section className="page-section">
      <div className="welcome-row">
        <div>
          <p className="eyebrow">READINESS WORKSPACE</p>
          <h1>Good to see you.</h1>
          <p className="section-description">
            Your account is active. Continue building a clear view of your
            organization&apos;s cryptographic readiness.
          </p>
        </div>
        <div className="welcome-mark">
          <BrandMark />
        </div>
      </div>

      <div className="overview-metrics">
        <MetricCard
          label="Account status"
          value="Active"
          detail="Access is enabled"
          indicator="green"
        />
        <MetricCard
          label="Workspace role"
          value={isAdministrator ? "Administrator" : "Member"}
          detail={
            isAdministrator
              ? "Management access enabled"
              : "Readiness workspace access"
          }
          indicator="blue"
        />
        <MetricCard
          label="API and data services"
          value={
            health?.status === "ok"
              ? "Responding"
              : health?.status === "degraded"
                ? "Degraded"
                : "Checking"
          }
          detail={
            health?.status === "ok"
              ? "Worker availability is not checked."
              : health?.status === "degraded"
                ? "A data dependency is unavailable; worker status is not checked."
                : "Service status is unavailable; worker status is not checked."
          }
          indicator={
            health?.status === "ok"
              ? "green"
              : health?.status === "degraded"
                ? "amber"
                : "muted"
          }
        />
      </div>

      <div className="workspace-card">
        <div className="workspace-card-header">
          <div>
            <p className="eyebrow">ASSESSMENT WORKFLOW</p>
            <h2>Verify and assess a website</h2>
          </div>
          <span className="coming-label">OWNER AUTHORIZED</span>
        </div>
        <p className="workspace-card-copy">
          Register a website, prove DNS ownership, request a TLS-only scan, and
          review persisted cryptographic observations and findings.
        </p>
        <button
          type="button"
          className="secondary-button"
          onClick={() => onNavigate("assessments")}
        >
          Open websites and assessments
          <ArrowIcon />
        </button>
      </div>

      <div className="workspace-card">
        <div className="workspace-card-header">
          <div>
            <p className="eyebrow">YOUR WORKSPACE</p>
            <h2>Digital Twin benchmarking</h2>
          </div>
          <span className="coming-label">CONTROLLED BASELINES</span>
        </div>
        <p className="workspace-card-copy">
          Explore evidence-backed Twin components and run fixed, trusted
          classical cryptography benchmarks. Uploaded application source is
          never executed.
        </p>
        <button
          type="button"
          className="secondary-button"
          onClick={() => onNavigate("digital-twins")}
        >
          Open Digital Twins
          <ArrowIcon />
        </button>
      </div>

      <div className="workspace-card">
        <div className="workspace-card-header">
          <div>
            <p className="eyebrow">APPROVED PQC MIGRATION</p>
            <h2>Review migration recommendations</h2>
          </div>
          <span className="coming-label">OWNER APPROVAL</span>
        </div>
        <p className="workspace-card-copy">
          Review evidence-backed recommendations and create an immutable
          approval package. Packages do not back up, change, deploy, verify, or
          roll back a website.
        </p>
        <button
          type="button"
          className="secondary-button"
          onClick={() => onNavigate("digital-twins")}
        >
          Review migration packages
          <ArrowIcon />
        </button>
      </div>
    </section>
  );
}

function AccountDetails({ user }: { user: UserResponse }) {
  return (
    <section className="page-section account-section">
      <div className="section-heading">
        <div>
          <p className="eyebrow">PROFILE</p>
          <h1>My account</h1>
          <p className="section-description">
            Account information and current workspace permissions.
          </p>
        </div>
      </div>
      <div className="profile-card">
        <div className="profile-avatar">
          {user.email.slice(0, 1).toUpperCase()}
        </div>
        <div className="profile-details">
          <div className="profile-field">
            <span>Email address</span>
            <strong>{user.email}</strong>
          </div>
          <div className="profile-field">
            <span>Account status</span>
            <strong className="profile-active">{user.status}</strong>
          </div>
          <div className="profile-field">
            <span>Workspace role</span>
            <strong>
              {user.role === "administrator" ? "Administrator" : "Member"}
            </strong>
          </div>
          <div className="profile-field">
            <span>Session security</span>
            <strong>HttpOnly cookie</strong>
          </div>
        </div>
      </div>
      <p className="profile-note">
        Role and account permissions are verified by the service for every
        protected request.
      </p>
    </section>
  );
}

function MetricCard({
  label,
  value,
  detail,
  indicator,
}: {
  label: string;
  value: string;
  detail: string;
  indicator: "green" | "blue" | "amber" | "muted";
}) {
  return (
    <article className="metric-card">
      <div className="metric-label">
        <span className={`metric-dot dot-${indicator}`} />
        {label}
      </div>
      <p className="metric-value">{value}</p>
      <p className="metric-detail">{detail}</p>
    </article>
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

export default App;
