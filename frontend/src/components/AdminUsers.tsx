import { useEffect, useState } from "react";
import {
  ApiError,
  fetchAdminUsers,
  updateAdminUser,
  type AccountRole,
  type AccountStatus,
  type AdminUserUpdate,
  type UserResponse,
} from "../lib/api";

interface AdminUsersProps {
  onSessionExpired: () => void;
}

type UserDraft = Pick<UserResponse, "role" | "status">;

function isSensitiveChange(
  current: UserResponse,
  next: UserDraft,
): boolean {
  const grantsAdmin = next.role === "administrator" && current.role !== next.role;
  const removesAdmin =
    current.role === "administrator" && next.role !== current.role;
  const suspendsAccount =
    next.status === "suspended" && current.status !== "suspended";
  return grantsAdmin || removesAdmin || suspendsAccount;
}

function errorText(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 403) {
      return "Your account cannot access administrator management.";
    }
    return error.message;
  }
  return "We couldn't reach administrator management. Try again.";
}

export function AdminUsers({ onSessionExpired }: AdminUsersProps) {
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [drafts, setDrafts] = useState<Record<string, UserDraft>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function loadUsers() {
      setLoading(true);
      setError(null);
      try {
        const result = await fetchAdminUsers();
        if (!active) return;
        setUsers(result);
        setDrafts(
          Object.fromEntries(
            result.map((user) => [
              user.id,
              { role: user.role, status: user.status },
            ]),
          ),
        );
      } catch (reason) {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          onSessionExpired();
        } else {
          setError(errorText(reason));
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadUsers();
    return () => {
      active = false;
    };
  }, [onSessionExpired]);

  function setDraft(user: UserResponse, field: keyof UserDraft, value: string) {
    setDrafts((current) => ({
      ...current,
      [user.id]: {
        ...(current[user.id] ?? { role: user.role, status: user.status }),
        [field]: value,
      },
    }));
    setSuccess(null);
    setError(null);
  }

  async function saveUser(user: UserResponse) {
    const draft = drafts[user.id] ?? {
      role: user.role,
      status: user.status,
    };
    const changes: AdminUserUpdate = {};
    if (draft.role !== user.role) changes.role = draft.role;
    if (draft.status !== user.status) changes.status = draft.status;
    if (Object.keys(changes).length === 0) return;

    if (
      isSensitiveChange(user, draft) &&
      !window.confirm(
        `Confirm this role or access change for ${user.email}? Administrator changes can affect who manages the workspace.`,
      )
    ) {
      return;
    }

    setBusyId(user.id);
    setError(null);
    setSuccess(null);
    try {
      const updated = await updateAdminUser(user.id, changes);
      setUsers((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      );
      setDrafts((current) => ({
        ...current,
        [updated.id]: { role: updated.role, status: updated.status },
      }));
      setSuccess(`Access settings updated for ${updated.email}.`);
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        onSessionExpired();
      } else {
        setError(errorText(reason));
      }
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="page-section">
      <div className="section-heading">
        <div>
          <p className="eyebrow">ADMINISTRATION</p>
          <h1>Account management</h1>
          <p className="section-description">
            Review account requests and manage workspace access.
          </p>
        </div>
        <span className="count-chip">
          {loading ? "Loading" : `${users.length} accounts`}
        </span>
      </div>

      <div className="admin-safety-note">
        <span className="safety-dot" />
        The service prevents changes that would leave the workspace without an
        active administrator.
      </div>

      {error && (
        <div className="notice notice-error" role="alert">
          <span className="notice-symbol">!</span>
          <span>{error}</span>
        </div>
      )}
      {success && (
        <div className="notice notice-success" role="status">
          <span className="notice-symbol">✓</span>
          <span>{success}</span>
        </div>
      )}

      <div className="admin-table-card">
        {loading ? (
          <div className="table-state" role="status">
            Loading accounts…
          </div>
        ) : error && users.length === 0 ? (
          <div className="table-state">
            <p>Account list is unavailable.</p>
            <p className="muted-copy">
              Resolve the issue above or sign in with an administrator account.
            </p>
          </div>
        ) : users.length === 0 ? (
          <div className="table-state">
            <p>No accounts yet.</p>
            <p className="muted-copy">
              New registration requests will appear here.
            </p>
          </div>
        ) : (
          <div className="table-scroll">
            <table className="admin-table">
              <thead>
                <tr>
                  <th scope="col">Account</th>
                  <th scope="col">Status</th>
                  <th scope="col">Role</th>
                  <th scope="col">Update access</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const draft = drafts[user.id] ?? {
                    role: user.role,
                    status: user.status,
                  };
                  const changed =
                    draft.role !== user.role || draft.status !== user.status;
                  return (
                    <tr key={user.id}>
                      <td>
                        <div className="account-cell">
                          <span className="avatar">
                            {user.email.slice(0, 1).toUpperCase()}
                          </span>
                          <span>
                            <span className="account-email">{user.email}</span>
                            <span className="account-id">
                              ID {user.id.slice(0, 8)}
                            </span>
                          </span>
                        </div>
                      </td>
                      <td>
                        <StatusBadge status={user.status} />
                      </td>
                      <td>
                        <span className="role-label">
                          {user.role === "administrator"
                            ? "Administrator"
                            : "Member"}
                        </span>
                      </td>
                      <td>
                        <div className="access-controls">
                          <label className="sr-only" htmlFor={`role-${user.id}`}>
                            Role for {user.email}
                          </label>
                          <select
                            id={`role-${user.id}`}
                            className="compact-select"
                            value={draft.role}
                            onChange={(event) =>
                              setDraft(
                                user,
                                "role",
                                event.target.value as AccountRole,
                              )
                            }
                            disabled={busyId === user.id}
                          >
                            <option value="member">Member</option>
                            <option value="administrator">Administrator</option>
                          </select>

                          <label
                            className="sr-only"
                            htmlFor={`status-${user.id}`}
                          >
                            Status for {user.email}
                          </label>
                          <select
                            id={`status-${user.id}`}
                            className="compact-select"
                            value={draft.status}
                            onChange={(event) =>
                              setDraft(
                                user,
                                "status",
                                event.target.value as AccountStatus,
                              )
                            }
                            disabled={busyId === user.id}
                          >
                            <option value="pending">Pending</option>
                            <option value="active">Active</option>
                            <option value="suspended">Suspended</option>
                          </select>
                          <button
                            type="button"
                            className="small-button"
                            disabled={!changed || busyId === user.id}
                            onClick={() => void saveUser(user)}
                          >
                            {busyId === user.id ? "Saving…" : "Save"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

function StatusBadge({ status }: { status: AccountStatus }) {
  const label = status.charAt(0).toUpperCase() + status.slice(1);
  return <span className={`status-badge status-${status}`}>{label}</span>;
}
