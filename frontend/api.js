// Thin fetch wrapper around the Izzy /api/v1 JSON API.
// The browser is authenticated by the session cookie set at login.

const BASE = "/api/v1";

async function req(method, path, opts = {}) {
  const init = { method, headers: {}, credentials: "same-origin" };
  if (opts.json !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.json);
  }
  if (opts.form) init.body = opts.form;

  const res = await fetch(BASE + path, init);
  if (opts.raw) return res;

  const ct = res.headers.get("content-type") || "";
  let data = null;
  if (ct.includes("application/json")) data = await res.json().catch(() => null);
  else data = await res.text().catch(() => null);

  if (!res.ok) {
    const detail = (data && data.detail) || data || res.statusText;
    throw { status: res.status, detail };
  }
  return data;
}

export const api = {
  // auth
  me: () => req("GET", "/auth/me"),
  login: (username, password) => {
    const f = new FormData();
    f.append("username", username);
    f.append("password", password);
    return req("POST", "/auth/login", { form: f });
  },
  logout: () => req("POST", "/auth/logout"),

  // rules
  rules: () => req("GET", "/rules"),
  createRule: (r) => req("POST", "/rules", { json: r }),
  updateRule: (id, r) => req("PATCH", `/rules/${id}`, { json: r }),
  deleteRule: (id) => req("DELETE", `/rules/${id}`, { raw: true }),
  moveRule: (id, body) => req("POST", `/rules/${id}/move`, { json: body }),

  // zones (F8 zone-based firewall lens over the rules)
  zones: () => req("GET", "/zones"),
  createZone: (z) => req("POST", "/zones", { json: z }),
  updateZone: (name, z) => req("PATCH", `/zones/${encodeURIComponent(name)}`, { json: z }),
  deleteZone: (name) => req("DELETE", `/zones/${encodeURIComponent(name)}`),
  syncZones: () => req("POST", "/zones/sync"),
  createPolicy: (p) => req("POST", "/zones/policy", { json: p }),

  // resources
  interfaces: () => req("GET", "/interfaces"),
  deviceList: () => req("GET", "/interfaces/devices"),
  autodetect: () => req("POST", "/interfaces/autodetect"),
  putInterfaces: (x) => req("PUT", "/interfaces", { json: x }),
  dhcp: () => req("GET", "/dhcp"),
  putDhcp: (x) => req("PUT", "/dhcp", { json: x }),
  dns: () => req("GET", "/dns"),
  putDns: (x) => req("PUT", "/dns", { json: x }),
  routes: () => req("GET", "/routes"),
  putRoutes: (x) => req("PUT", "/routes", { json: x }),
  portforwards: () => req("GET", "/nat/portforwards"),
  putPortforwards: (x) => req("PUT", "/nat/portforwards", { json: x }),
  natmasq: () => req("GET", "/nat/masquerade"),
  putNatmasq: (x) => req("PUT", "/nat/masquerade", { json: x }),
  nptv6: () => req("GET", "/nat/nptv6"),
  putNptv6: (x) => req("PUT", "/nat/nptv6", { json: x }),
  settings: () => req("GET", "/settings"),
  patchSettings: (x) => req("PATCH", "/settings", { json: x }),

  // observability
  counters: () => req("GET", "/system/counters"),
  ruleset: () => req("GET", "/system/ruleset"),
  conntrack: () => req("GET", "/system/conntrack"),
  logs: () => req("GET", "/system/logs"),
  routesTable: () => req("GET", "/system/routes"),
  interfaceAddrs: () => req("GET", "/system/interface-addrs"),
  status: () => req("GET", "/system/status"),
  report: () => req("GET", "/system/report"),

  // lifecycle
  configStatus: () => req("GET", "/config/status"),
  diff: () => req("GET", "/config/diff"),
  apply: (message, confirm) => req("POST", "/config/apply", { json: { message, confirm } }),
  confirm: () => req("POST", "/config/confirm"),
  discard: () => req("POST", "/config/discard"),
  rollback: (ref) => req("POST", "/config/rollback", { json: { ref } }),
  reset: () => req("POST", "/config/reset"),
  savepoint: (message, tag) => req("POST", "/config/savepoint", { json: { message, tag } }),
  history: () => req("GET", "/config/history"),
  exportUrl: () => BASE + "/config/export",
  importConfig: (file) => {
    const f = new FormData();
    f.append("file", file);
    return req("POST", "/config/import", { form: f });
  },
};
