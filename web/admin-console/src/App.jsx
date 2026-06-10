import { useEffect, useState } from "react";
import { api } from "./api.js";
import { t } from "./i18n.js";

const views = ["dashboard", "employees", "certificates", "audit", "settings"];

export default function App() {
  const [locale, setLocale] = useState("zh-CN");
  const [session, setSession] = useState(null);
  const [activeView, setActiveView] = useState("dashboard");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loginForm, setLoginForm] = useState({ username: "root-admin", password: "change-me-now" });
  const [employeeForm, setEmployeeForm] = useState({ employee_id: "", full_name: "", email: "" });
  const [employeeFilter, setEmployeeFilter] = useState({ query: "", status: "" });
  const [certificateFilter, setCertificateFilter] = useState({ scope: "employee", status: "", employeeId: "", username: "" });
  const [dashboard, setDashboard] = useState(null);
  const [employees, setEmployees] = useState([]);
  const [certificates, setCertificates] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [roles, setRoles] = useState([]);
  const [issuedBundle, setIssuedBundle] = useState(null);

  async function bootstrapSession() {
    setLoading(true);
    setError("");
    try {
      const current = await api.me();
      setSession(current);
      setLocale(current.locale || "zh-CN");
      await refreshAll(current.locale || "zh-CN", certificateFilter.scope);
    } catch (err) {
      setSession(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    bootstrapSession();
  }, []);

  async function refreshAll(nextLocale = locale, scope = certificateFilter.scope) {
    const [dashboardResult, employeesResult, certificatesResult, auditsResult, rolesResult] = await Promise.all([
      api.dashboard(),
      api.employees(employeeFilter),
      api.certificates({
        scope,
        employeeId: certificateFilter.employeeId,
        username: certificateFilter.username,
        status: certificateFilter.status
      }),
      api.auditLogs(),
      api.roles()
    ]);

    setDashboard(dashboardResult.stats);
    setEmployees(employeesResult.items || []);
    setCertificates(certificatesResult.items || []);
    setAuditLogs(auditsResult.items || []);
    setRoles(rolesResult.items || []);
    setLocale(nextLocale);
  }

  async function handleLogin(event) {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      const current = await api.login({ ...loginForm, locale });
      setSession(current);
      setNotice(t(locale, "actionOk"));
      await refreshAll(locale, certificateFilter.scope);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleCreateEmployee(event) {
    event.preventDefault();
    setError("");
    try {
      await api.createEmployee(employeeForm);
      setNotice(t(locale, "createdOk"));
      setEmployeeForm({ employee_id: "", full_name: "", email: "" });
      await refreshAll();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleLogout() {
    await api.logout();
    setSession(null);
    setIssuedBundle(null);
    setNotice("");
  }

  async function handleIssueCertificate(employeeID) {
    setError("");
    try {
      const bundle = await api.issueEmployeeCertificate(employeeID);
      setIssuedBundle(bundle);
      setNotice(t(locale, "actionOk"));
      await refreshAll();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleSuspendEmployee(employeeID) {
    setError("");
    try {
      await api.suspendEmployee(employeeID);
      setNotice(t(locale, "actionOk"));
      await refreshAll();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleRevokeCertificate(scope, fingerprint) {
    setError("");
    try {
      await api.revokeCertificate({ scope, fingerprint });
      setNotice(t(locale, "actionOk"));
      await refreshAll();
    } catch (err) {
      setError(err.message);
    }
  }

  function renderLogin() {
    return (
      <main className="auth-shell">
        <section className="auth-panel">
          <p className="eyebrow">{t(locale, "appSubtitle")}</p>
          <h1>{t(locale, "loginTitle")}</h1>
          <p className="hint">{t(locale, "loginHint")}</p>
          <form className="form-grid" onSubmit={handleLogin}>
            <label>
              <span>{t(locale, "username")}</span>
              <input
                value={loginForm.username}
                onChange={(event) => setLoginForm((current) => ({ ...current, username: event.target.value }))}
              />
            </label>
            <label>
              <span>{t(locale, "password")}</span>
              <input
                type="password"
                value={loginForm.password}
                onChange={(event) => setLoginForm((current) => ({ ...current, password: event.target.value }))}
              />
            </label>
            <button disabled={loading} type="submit">
              {t(locale, "signIn")}
            </button>
          </form>
          <div className="locale-toggle">
            <span>{t(locale, "language")}</span>
            <button onClick={() => setLocale("zh-CN")} type="button">中文</button>
            <button onClick={() => setLocale("en-US")} type="button">EN</button>
          </div>
          {error ? <p className="banner error">{error}</p> : null}
        </section>
      </main>
    );
  }

  if (!session) {
    return renderLogin();
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <p className="eyebrow">{t(locale, "appSubtitle")}</p>
          <h1>{t(locale, "appTitle")}</h1>
        </div>
        <nav className="nav-list">
          {views.map((view) => (
            <button
              key={view}
              className={activeView === view ? "nav-item active" : "nav-item"}
              onClick={() => setActiveView(view)}
              type="button"
            >
              {t(locale, view)}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="segmented-control">
            <button className={locale === "zh-CN" ? "segment active" : "segment"} onClick={() => setLocale("zh-CN")} type="button">中文</button>
            <button className={locale === "en-US" ? "segment active" : "segment"} onClick={() => setLocale("en-US")} type="button">EN</button>
          </div>
          <button className="secondary-button" onClick={handleLogout} type="button">
            {t(locale, "logout")}
          </button>
        </div>
      </aside>

      <main className="content">
        <header className="topbar">
          <div className="topbar-copy">
            <h2>{t(locale, activeView)}</h2>
            <p>{t(locale, "me")}: {session.display_name} ({session.username})</p>
          </div>
          <div className="topbar-actions">
            <button className="secondary-button" type="button" onClick={() => refreshAll()}>
              {t(locale, "refresh")}
            </button>
            <a
              className="accent-link"
              href={`/api/admin/certificates/admin/${encodeURIComponent(session.username)}/download?locale=${encodeURIComponent(locale)}`}
            >
              {t(locale, "downloadMyAdminBundle")}
            </a>
          </div>
        </header>

        {error ? <p className="banner error">{error}</p> : null}
        {notice ? <p className="banner success">{notice}</p> : null}

        {activeView === "dashboard" ? (
          <section className="stack">
            <div className="stat-grid">
              {[
                ["statsEmployees", dashboard?.employees_total || 0],
                ["statsActiveEmployees", dashboard?.employees_active || 0],
                ["statsEmployeeCerts", dashboard?.employee_certificates || 0],
                ["statsAdminCerts", dashboard?.admin_certificates || 0],
                ["statsAudit", dashboard?.audit_events || 0]
              ].map(([label, value]) => (
                <article className="stat-card" key={label}>
                  <p className="stat-label">{t(locale, label)}</p>
                  <strong>{value}</strong>
                </article>
              ))}
            </div>
            <section className="panel">
              <div className="panel-header">
                <h3>{t(locale, "recentAudit")}</h3>
              </div>
              <AuditTable items={auditLogs.slice(0, 6)} empty={t(locale, "noData")} />
            </section>
          </section>
        ) : null}

        {activeView === "employees" ? (
          <section className="stack">
            <div className="split-grid">
              <form className="panel form-grid" onSubmit={handleCreateEmployee}>
                <div className="panel-header">
                  <h3>{t(locale, "registerEmployee")}</h3>
                </div>
                <label>
                  <span>{t(locale, "employeeId")}</span>
                  <input value={employeeForm.employee_id} onChange={(event) => setEmployeeForm((current) => ({ ...current, employee_id: event.target.value }))} />
                </label>
                <label>
                  <span>{t(locale, "fullName")}</span>
                  <input value={employeeForm.full_name} onChange={(event) => setEmployeeForm((current) => ({ ...current, full_name: event.target.value }))} />
                </label>
                <label>
                  <span>{t(locale, "email")}</span>
                  <input value={employeeForm.email} onChange={(event) => setEmployeeForm((current) => ({ ...current, email: event.target.value }))} />
                </label>
                <button className="primary-button form-submit" type="submit">{t(locale, "create")}</button>
              </form>

              <section className="panel">
                <div className="toolbar">
                  <div className="panel-header">
                    <h3>{t(locale, "employees")}</h3>
                  </div>
                  <div className="filter-row">
                    <input
                      className="filter-control filter-search"
                      placeholder={t(locale, "query")}
                      value={employeeFilter.query}
                      onChange={(event) => setEmployeeFilter((current) => ({ ...current, query: event.target.value }))}
                    />
                    <select className="filter-control" value={employeeFilter.status} onChange={(event) => setEmployeeFilter((current) => ({ ...current, status: event.target.value }))}>
                      <option value="">{t(locale, "all")}</option>
                      <option value="active">{t(locale, "active")}</option>
                      <option value="suspended">{t(locale, "suspended")}</option>
                    </select>
                    <button className="secondary-button filter-button" type="button" onClick={() => refreshAll()}>
                      {t(locale, "refresh")}
                    </button>
                  </div>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>{t(locale, "employeeId")}</th>
                        <th>{t(locale, "fullName")}</th>
                        <th>{t(locale, "email")}</th>
                        <th>{t(locale, "status")}</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {employees.length ? employees.map((employee) => (
                        <tr key={employee.employee_id}>
                          <td>{employee.employee_id}</td>
                          <td>{employee.full_name}</td>
                          <td>{employee.email}</td>
                          <td><span className={`status-pill ${employee.status}`}>{employee.status}</span></td>
                          <td className="action-cell">
                            <div className="actions">
                              <button className="table-button" type="button" onClick={() => handleIssueCertificate(employee.employee_id)}>{t(locale, "issueCertificate")}</button>
                              <button className="secondary-button table-button" type="button" onClick={() => handleSuspendEmployee(employee.employee_id)}>{t(locale, "suspendEmployee")}</button>
                            </div>
                          </td>
                        </tr>
                      )) : (
                        <tr>
                          <td colSpan="5">{t(locale, "noData")}</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
            {issuedBundle ? (
              <section className="panel">
                <div className="panel-header">
                  <h3>{t(locale, "issueCertificate")}</h3>
                </div>
                <pre className="code-block">{JSON.stringify(issuedBundle, null, 2)}</pre>
              </section>
            ) : null}
          </section>
        ) : null}

        {activeView === "certificates" ? (
          <section className="panel">
            <div className="toolbar">
              <div className="panel-header">
                <h3>{certificateFilter.scope === "employee" ? t(locale, "employeeCertificates") : t(locale, "adminCertificates")}</h3>
              </div>
              <div className="filter-row">
                <select className="filter-control" value={certificateFilter.scope} onChange={(event) => setCertificateFilter((current) => ({ ...current, scope: event.target.value }))}>
                  <option value="employee">{t(locale, "employeeScope")}</option>
                  <option value="admin">{t(locale, "adminScope")}</option>
                </select>
                <select className="filter-control" value={certificateFilter.status} onChange={(event) => setCertificateFilter((current) => ({ ...current, status: event.target.value }))}>
                  <option value="">{t(locale, "all")}</option>
                  <option value="active">{t(locale, "active")}</option>
                  <option value="revoked">{t(locale, "revoked")}</option>
                </select>
                <button className="secondary-button filter-button" type="button" onClick={() => refreshAll(locale, certificateFilter.scope)}>
                  {t(locale, "refresh")}
                </button>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>{t(locale, "scope")}</th>
                    <th>{t(locale, "status")}</th>
                    <th>{t(locale, "issuedAt")}</th>
                    <th>{t(locale, "expiresAt")}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {certificates.length ? certificates.map((record) => (
                    <tr key={record.certificate_id}>
                      <td>{record.certificate_id}</td>
                      <td>{certificateFilter.scope}</td>
                      <td><span className={`status-pill ${record.status}`}>{record.status}</span></td>
                      <td>{record.issued_at}</td>
                      <td>{record.expires_at}</td>
                      <td className="action-cell">
                        <div className="actions">
                          <button className="danger-button table-button" type="button" onClick={() => handleRevokeCertificate(certificateFilter.scope, record.fingerprint)}>
                            {t(locale, "revokeCertificate")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  )) : (
                    <tr>
                      <td colSpan="6">{t(locale, "noData")}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        ) : null}

        {activeView === "audit" ? (
          <section className="panel">
            <div className="panel-header">
              <h3>{t(locale, "recentAudit")}</h3>
            </div>
            <AuditTable items={auditLogs} empty={t(locale, "noData")} />
          </section>
        ) : null}

        {activeView === "settings" ? (
          <section className="split-grid">
            <article className="panel">
              <div className="panel-header">
                <h3>{t(locale, "permissions")}</h3>
              </div>
              <div className="chip-grid">
                {session.permissions.map((permission) => (
                  <span className="chip" key={permission}>{permission}</span>
                ))}
              </div>
            </article>
            <article className="panel">
              <div className="panel-header">
                <h3>{t(locale, "roles")}</h3>
              </div>
              <div className="stack">
                {roles.length ? roles.map((role) => (
                  <div className="role-card" key={role.id}>
                    <strong>{role.name}</strong>
                    <p>{role.id}</p>
                    <div className="chip-grid">
                      {role.permissions.map((permission) => (
                        <span className="chip subtle" key={`${role.id}-${permission}`}>{permission}</span>
                      ))}
                    </div>
                  </div>
                )) : <p>{t(locale, "noData")}</p>}
              </div>
            </article>
          </section>
        ) : null}
      </main>
    </div>
  );
}

function AuditTable({ items, empty }) {
  if (!items.length) {
    return <p>{empty}</p>;
  }
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Actor</th>
            <th>Action</th>
            <th>Message</th>
            <th>At</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id}>
              <td>{item.actor}</td>
              <td className="mono-cell">{item.action}</td>
              <td className="message-cell">{item.message}</td>
              <td>{item.occurred_at}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
