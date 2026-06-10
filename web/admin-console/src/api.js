async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    ...options
  });

  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json")
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    throw new Error(payload.error || payload || `HTTP ${response.status}`);
  }
  return payload;
}

export const api = {
  login: (body) =>
    request("/api/admin/auth/login", {
      method: "POST",
      body: JSON.stringify(body)
    }),
  logout: () =>
    request("/api/admin/auth/logout", {
      method: "POST",
      body: JSON.stringify({})
    }),
  me: () => request("/api/admin/auth/me"),
  dashboard: () => request("/api/admin/dashboard"),
  employees: ({ query = "", status = "" } = {}) =>
    request(`/api/admin/employees?query=${encodeURIComponent(query)}&status=${encodeURIComponent(status)}`),
  createEmployee: (body) =>
    request("/api/admin/employees", {
      method: "POST",
      body: JSON.stringify(body)
    }),
  suspendEmployee: (employeeID) =>
    request(`/api/admin/employees/${encodeURIComponent(employeeID)}/suspend`, {
      method: "POST"
    }),
  issueEmployeeCertificate: (employeeID) =>
    request(`/api/admin/employees/${encodeURIComponent(employeeID)}/certificates`, {
      method: "POST"
    }),
  certificates: ({ scope = "employee", employeeId = "", username = "", status = "" } = {}) =>
    request(
      `/api/admin/certificates?scope=${encodeURIComponent(scope)}&employee_id=${encodeURIComponent(employeeId)}&username=${encodeURIComponent(username)}&status=${encodeURIComponent(status)}`
    ),
  revokeCertificate: (body) =>
    request("/api/admin/certificates/revoke", {
      method: "POST",
      body: JSON.stringify(body)
    }),
  auditLogs: () => request("/api/admin/audit-logs"),
  roles: () => request("/api/admin/roles")
};
