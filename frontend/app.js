// Izzy Firewall UI - Alpine component. Exposes window.izzyApp for x-data.
import { api } from "./api.js";

function izzyApp() {
  return {
    ready: false,
    authed: false,
    user: "",
    loginUser: "",
    loginPass: "",
    loginError: "",

    view: "rules",
    rules: [],
    counters: {},
    interfaces: [],
    settings: { protocol_mode: 'ipv4', ipv4_enabled: true, ipv6_enabled: false, nat_enabled: true, ipv6_nat_enabled: false, ipv6_pd_enabled: false, nat64_enabled: false, nat64_prefix: '64:ff9b::/96', nat64_pool4: '', nat64_dns64: '2001:4860:4860::6464', ssh_enabled: false, ssh_listen: [], zones_enabled: false, commit_confirm_timeout: 120 },
    activeIface: "WAN",
    showAutoRules: false,

    // Zones (F8): the zone-based firewall lens. zoneMatrix is the GET /zones payload
    // (zone defs + the from->to policy matrix derived from rules.csv). Zone defs and
    // policy add use their own modals; policy enable/delete reuse the /rules endpoints.
    zoneMatrix: { zones: [], self_zones: [], row_zones: [], col_zones: [], policies: [], interfaces: [] },
    showZoneModal: false,
    zoneForm: { editing: null, name: "", interfaces: [], description: "" },
    zoneFormError: "",
    showPolicyModal: false,
    policyForm: {},
    policyFormError: "",

    cfg: { dirty: false, pending_confirm: null, deadline: null, version: "", apply_live: true },
    countdown: 0,
    _ctrTimer: null,
    _cdTimer: null,
    _stTimer: null,

    ruleset: { rendered: "", live: null },
    logs: [],
    conntrack: { available: false, entries: [] },
    history: [],
    diffText: "",
    observeTab: "ruleset",

    // Reports: live-state text blocks a student copies into a lab report. sections come
    // from GET /system/report (one per tab); reportInclude drives the All tab's checkbox
    // config bar so sections can be suppressed before copy/paste.
    report: { sections: [], loading: false },
    reportTab: "interfaces",
    reportInclude: {},

    dhcp: [],
    dns: [],
    portforwards: [],
    natmasq: [],
    nptv6: [],
    routes: [],
    devices: [],
    liveV6: {},  // logical interface name -> [live global IPv6 CIDRs] (SLAAC/DHCPv6)
    // Prefix lengths for the mask pull-downs, /32 first down to /1.
    prefixes: Array.from({ length: 32 }, (_, k) => 32 - k),
    prefixes6: Array.from({ length: 128 }, (_, k) => 128 - k),

    showModal: false,
    showAbout: false,
    showRestore: false,
    convOpen: false,
    convX: 240,
    convY: 76,
    effectiveRoutes: [],
    showEffective: true,  // Effective-routes table is collapsible (starts open)
    editing: null,
    form: {},
    formError: "",

    toastMsg: null,
    toastErr: false,

    // ---- lifecycle ----
    async init() {
      try {
        const me = await api.me();
        this.user = me.user;
        this.authed = true;
        await this.loadAll();
        this.startPolls();
      } catch (e) {
        this.authed = false;
      } finally {
        this.ready = true;
      }
    },

    async doLogin() {
      this.loginError = "";
      try {
        const r = await api.login(this.loginUser, this.loginPass);
        this.user = r.user;
        this.authed = true;
        this.loginPass = "";
        await this.loadAll();
        this.startPolls();
      } catch (e) {
        this.loginError = typeof e.detail === "string" ? e.detail : "Login failed";
      }
    },

    async logout() {
      this.stopPolls();
      await api.logout().catch(() => {});
      this.authed = false;
    },

    async loadAll() {
      const [rules, ifaces, settings] = await Promise.all([
        api.rules(), api.interfaces(), api.settings(),
      ]);
      this.rules = rules;
      this.interfaces = ifaces;
      this.settings = settings;
      await this.refreshStatus();
      await this.refreshCounters();
    },

    startPolls() {
      this.stopPolls();
      this._ctrTimer = setInterval(() => this.refreshCounters(), 3000);
      this._cdTimer = setInterval(() => this.tickCountdown(), 1000);
      this._stTimer = setInterval(() => { if (this.authed) this.refreshStatus(); }, 5000);
    },
    stopPolls() {
      clearInterval(this._ctrTimer);
      clearInterval(this._cdTimer);
      clearInterval(this._stTimer);
    },

    async refreshCounters() {
      if (!this.authed) return;
      try { this.counters = await api.counters(); } catch (e) {}
    },

    async refreshStatus() {
      try { this.cfg = await api.configStatus(); } catch (e) {}
      if (this.cfg.pending_confirm) this.tickCountdown();
    },

    tickCountdown() {
      if (this.cfg.deadline) {
        const left = Math.max(0, Math.round(this.cfg.deadline - Date.now() / 1000));
        this.countdown = left;
        if (left === 0 && this.cfg.pending_confirm) {
          // server auto-reverted
          this.cfg.pending_confirm = null;
          this.toast("Commit-confirm expired - changes auto-reverted.", true);
          this.loadAll();
        }
      } else {
        this.countdown = 0;
      }
    },

    // ---- rules helpers ----
    get ifaceTabs() {
      return this.interfaces.filter((i) => i.enabled);
    },
    zoneClass(name) {
      const n = (name || "").toUpperCase();
      if (n === "WAN") return "wan";
      if (n === "LAN") return "lan";
      if (n === "ALL") return "all";
      return "opt";
    },
    // System-managed rules: auto rules (DHCP / SLAAC / DHCPv6 client + DHCP / DNS /
    // SSH server) and return-traffic (established,related) rules. Both are disable-able
    // but not deletable, hidden from the main list, and shown together in the single
    // "Auto-generated rules" group.
    isManaged(r) {
      return r.auto || (!r.locked && (r.state || "").includes("established"));
    },
    // Protocol-focus scope for a rule's family: an ipv6 rule needs IPv6 on, an ipv4 rule
    // needs IPv4 on; both/any always show (the management rules + Default Deny). So an
    // IPv6-only focus hides the IPv4 rules (they are not rendered either - see U14).
    familyInScope(r) {
      if (r.family === 'ipv6') return this.settings.ipv6_enabled;
      if (r.family === 'ipv4') return this.settings.ipv4_enabled;
      return true;
    },
    get visibleRules() {
      // Only the locked any/any Default Deny shows on every tab; other rules (incl. a
      // locked LAN anti-lockout rule) show on their own interface. Managed rules hidden.
      const isDeny = (r) => r.locked && r.interface === "any";
      const inView = (r) =>
        this.activeIface === "all" || r.interface === this.activeIface || isDeny(r);
      const out = this.rules.filter((r) => inView(r) && !this.isManaged(r) && this.familyInScope(r));
      if (this.activeIface !== "all") return out;
      // On the All tab, group by interface (WAN first, per the tab order), keeping
      // each interface's rules in their application order; "any" (Default Deny) last.
      const order = this.ifaceTabs.map((t) => t.name);
      const rank = (iface) => { const i = order.indexOf(iface); return i === -1 ? order.length : i; };
      return out
        .map((r, i) => ({ r, i }))
        .sort((a, b) => rank(a.r.interface) - rank(b.r.interface) || a.i - b.i)
        .map((x) => x.r);
    },
    get autoRules() {
      const inView = (r) => this.activeIface === "all" || r.interface === this.activeIface;
      return this.rules.filter((r) => inView(r) && this.isManaged(r) && this.familyInScope(r));
    },
    // Protocol-focus visibility for a DNS entry: an A record / v4 upstream needs IPv4 on;
    // an AAAA / IPv6 client DNS / v6 upstream needs IPv6 on; CNAME/MX/TXT/PTR are neutral.
    dnsInScope(d) {
      if (d.type === 'client6' || d.record === 'AAAA') return this.settings.ipv6_enabled;
      if (d.record === 'A') return this.settings.ipv4_enabled;
      if (d.type === 'upstream') return (d.address || '').includes(':') ? this.settings.ipv6_enabled : this.settings.ipv4_enabled;
      return true;
    },
    // A CIDR / IP is in protocol-focus scope by family (used to hide v4 NAT entries in
    // IPv6-only mode and vice versa).
    cidrInScope(v) {
      return (v || '').includes(':') ? this.settings.ipv6_enabled : this.settings.ipv4_enabled;
    },
    counterFor(id) {
      const c = this.counters[id];
      if (!c) return "-";
      return `${c.packets} pkts · ${this.humanBytes(c.bytes)}`;
    },
    humanBytes(b) {
      if (b < 1024) return b + " B";
      if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
      return (b / 1048576).toFixed(1) + " MB";
    },
    matchSummary(r) {
      const parts = [];
      if (r.source) parts.push("from " + r.source);
      if (r.destination) parts.push("to " + r.destination);
      if (r.protocol) parts.push((r.protocol === "tcp_udp" ? "tcp/udp" : r.protocol) + (r.dest_port ? ":" + r.dest_port : ""));
      if (r.state) parts.push("state " + r.state);
      return parts.length ? parts.join(" ") : "any";
    },

    // ---- zones (F8 zone-based firewall lens) ----
    async loadZones() {
      this.zoneMatrix = await api.zones();
    },
    // Policies in one matrix cell (from-zone -> to-zone). Each policy IS a rule.
    zonePolicies(from, to) {
      return this.zoneMatrix.policies.filter(
        (p) => p.from_zone === from && p.to_zone === to && this.familyInScope(p));
    },
    zoneIsSpecial(z) { return z === "any" || z === "firewall"; },
    zoneLabel(z) {
      if (z === "firewall") return "firewall";
      if (z === "any") return "any";
      return z;
    },
    // action + match, e.g. "allow tcp:443" / "drop all".
    policySummary(p) {
      const a = p.action === "accept" ? "allow" : (p.action === "drop" ? "drop" : "reject");
      const m = this.matchSummary(p);
      return a + " " + (m === "any" ? "all" : m);
    },
    // Source zones for the Add-policy selector exclude 'any' (a policy must originate on
    // a real interface); to-zones are every column (incl. firewall + any).
    get fromZoneOptions() { return (this.zoneMatrix.row_zones || []).filter((z) => z !== "any"); },
    get toZoneOptions() { return this.zoneMatrix.col_zones || []; },

    async zonesMutated() {
      await this.loadZones();
      await this.loadRules();
      await this.refreshStatus();
      await this.refreshCounters();
    },
    async zonesGuard(fn) {
      try { await fn(); await this.zonesMutated(); }
      catch (e) { this.toast(this.errText(e), true); }
    },

    // zone definition CRUD (writes zones.csv only; rules untouched)
    zoneFormHas(name) { return this.zoneForm.interfaces.includes(name); },
    zoneFormToggle(name) {
      const a = this.zoneForm.interfaces, i = a.indexOf(name);
      if (i === -1) a.push(name); else a.splice(i, 1);
    },
    openAddZone() {
      this.zoneForm = { editing: null, name: "", interfaces: [], description: "" };
      this.zoneFormError = ""; this.showZoneModal = true;
    },
    openEditZone(z) {
      this.zoneForm = { editing: z.name, name: z.name, interfaces: [...z.interfaces], description: z.description || "" };
      this.zoneFormError = ""; this.showZoneModal = true;
    },
    async saveZone() {
      this.zoneFormError = "";
      const f = this.zoneForm;
      const body = { name: f.name, interfaces: f.interfaces, description: f.description };
      try {
        if (f.editing) await api.updateZone(f.editing, body);
        else await api.createZone(body);
        this.showZoneModal = false;
        await this.zonesMutated();
      } catch (e) { this.zoneFormError = this.errText(e); }
    },
    async deleteZone(z) {
      if (!confirm(`Delete zone "${z.name}"? Its interfaces become their own zones; the underlying rules are unchanged.`)) return;
      await this.zonesGuard(() => api.deleteZone(z.name));
    },
    async syncZones() {
      if (!confirm("Replace the current zones with the default layout (WAN -> untrust, every other interface -> trust)? This only relabels interfaces; your rules are unchanged.")) return;
      await this.zonesGuard(() => api.syncZones());
    },

    // add a policy (zones -> rules: expands to one rule per from-zone interface)
    openAddPolicy(from = "", to = "") {
      this.policyForm = {
        from_zone: from, to_zone: to, action: "accept",
        family: this.settings.protocol_mode === "ipv6" ? "ipv6" : "ipv4",
        protocol: "", dest_port: "", source: "", state: "", log: false, enabled: true, description: "",
      };
      this.policyFormError = ""; this.showPolicyModal = true;
    },
    async savePolicy() {
      this.policyFormError = "";
      try {
        await api.createPolicy(this.policyForm);
        this.showPolicyModal = false;
        await this.zonesMutated();
      } catch (e) { this.policyFormError = this.errText(e); }
    },
    // policy enable/delete reuse the rule endpoints (a policy row IS a rule).
    async togglePolicy(p) {
      if (p.locked) return;
      await this.zonesGuard(() => api.updateRule(p.id, { enabled: !p.enabled }));
    },
    async deletePolicy(p) {
      if (p.locked || p.auto) return;
      if (!confirm(`Delete this policy (rule ${p.id}: ${this.policySummary(p)})?`)) return;
      await this.zonesGuard(() => api.deleteRule(p.id));
    },

    async mutated() {
      await this.loadRules();
      await this.refreshStatus();
      await this.refreshCounters();
    },
    async loadRules() {
      this.rules = await api.rules();
    },

    async toggleEnabled(r) {
      if (r.locked) return;
      await this.guard(() => api.updateRule(r.id, { enabled: !r.enabled }));
    },
    async toggleLog(r) {
      await this.guard(() => api.updateRule(r.id, { log: !r.log }));
    },
    async setAction(r, action) {
      await this.guard(() => api.updateRule(r.id, { action }));
    },
    async move(r, direction) {
      if (r.locked) return;
      await this.guard(() => api.moveRule(r.id, { direction }));
    },
    async removeRule(r) {
      if (r.locked) return;
      const isReturn = (r.state || "").includes("established");
      const msg = isReturn
        ? `Remove "${r.description || r.id}"?\n\nThis is a RETURN-TRAFFIC rule. Deleting it breaks replies to connections started from inside, so LAN clients can lose internet access. Are you sure?`
        : `Delete rule ${r.id} (${r.description || "no description"})?`;
      if (!confirm(msg)) return;
      await this.guard(() => api.deleteRule(r.id));
    },

    async guard(fn) {
      try {
        await fn();
        await this.mutated();
      } catch (e) {
        this.toast(this.errText(e), true);
      }
    },
    errText(e) {
      return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail || e);
    },

    // ---- modal add/edit ----
    openAdd() {
      const iface = this.activeIface !== "all" ? this.activeIface
        : (this.ifaceTabs[0] ? this.ifaceTabs[0].name : "LAN");
      this.editing = null;
      this.formError = "";
      this.form = {
        // In IPv6-only mode default a new rule to ipv6; otherwise ipv4.
        interface: iface, direction: "through",
        family: this.settings.protocol_mode === "ipv6" ? "ipv6" : "ipv4", action: "accept",
        source: "", destination: "", protocol: "", dest_port: "",
        state: "", enabled: true, log: false, description: "",
      };
      this.showModal = true;
    },
    openEdit(r) {
      this.editing = r;
      this.formError = "";
      this.form = { ...r };
      this.showModal = true;
    },
    async saveRule() {
      this.formError = "";
      const f = this.form;
      const payload = {
        interface: f.interface, direction: f.direction || "through",
        family: f.family, action: f.action,
        source: f.source || "", destination: f.destination || "",
        protocol: f.protocol || "", dest_port: f.dest_port || "",
        state: f.state || "", enabled: !!f.enabled, log: !!f.log,
        description: f.description || "",
      };
      try {
        if (this.editing) await api.updateRule(this.editing.id, payload);
        else await api.createRule(payload);
        this.showModal = false;
        await this.mutated();
      } catch (e) {
        this.formError = this.errText(e);
      }
    },

    // ---- lifecycle verbs ----
    async commitChanges() {
      if (!this.cfg.dirty) return;
      if (!confirm("Apply and commit all staged changes now? This updates the live system.")) return;
      await this.applyChanges(false);
    },
    async applyChanges(confirm) {
      try {
        const r = await api.apply("Apply changes from UI", !!confirm);
        if (r.pending_confirm) {
          this.toast("Applied with commit-confirm - confirm before the timer expires.");
        } else {
          this.toast("Changes applied.");
        }
        await this.refreshStatus();
        await this.refreshCounters();
      } catch (e) {
        this.toast(this.errText(e), true);
      }
    },
    async confirmChanges() {
      try { await api.confirm(); this.toast("Change confirmed."); }
      catch (e) { this.toast(this.errText(e), true); }
      await this.refreshStatus();
    },
    async discardChanges() {
      if (!confirm("Discard all staged (unapplied) changes?")) return;
      await api.discard().catch((e) => this.toast(this.errText(e), true));
      await this.loadAll();
      this.toast("Staged changes discarded.");
    },
    async resetDefaults() {
      if (!confirm("Reset the box to the brand-new-router defaults? History will be wiped.")) return;
      try {
        await api.reset();
        // Reset re-seeds interfaces, settings, tabs and more, so reload the whole
        // UI from a clean slate rather than patching live state.
        this.toast("Reset to defaults. Reloading...");
        setTimeout(() => window.location.reload(), 700);
      } catch (e) { this.toast(this.errText(e), true); }
    },
    exportConfig() { window.location = api.exportUrl(); },
    async importConfig(ev) {
      const file = ev.target.files[0];
      if (!file) return;
      try { await api.importConfig(file); await this.loadAll(); this.toast("Config imported & applied."); }
      catch (e) { this.toast(this.errText(e), true); }
      ev.target.value = "";
    },

    // ---- observability ----
    async loadObserve() {
      try {
        if (this.observeTab === "ruleset") this.ruleset = await api.ruleset();
        else if (this.observeTab === "logs") this.logs = (await api.logs()).lines || [];
        else if (this.observeTab === "conntrack") this.conntrack = await api.conntrack();
        else if (this.observeTab === "history") this.history = await api.history();
        else if (this.observeTab === "diff") this.diffText = (await api.diff()).diff || "";
      } catch (e) { this.toast(this.errText(e), true); }
    },
    setObserveTab(t) { this.observeTab = t; this.loadObserve(); },

    // ---- reports ----
    async loadReport() {
      this.report.loading = true;
      try {
        const r = await api.report();
        this.report.sections = r.sections || [];
        // Default every section to "included" in the All block, preserving any prior
        // choice the student already toggled this session.
        const inc = {};
        for (const s of this.report.sections) inc[s.key] = this.reportInclude[s.key] !== false;
        this.reportInclude = inc;
        // Keep the active tab valid if the section set changed.
        if (this.reportTab !== "all" && !this.report.sections.some((s) => s.key === this.reportTab)) {
          this.reportTab = this.report.sections[0]?.key || "all";
        }
      } catch (e) { this.toast(this.errText(e), true); }
      finally { this.report.loading = false; }
    },
    // The All tab's text: the included sections joined with labeled separators. A method
    // (not a getter) so it re-evaluates when reportInclude checkboxes toggle.
    reportAllText() {
      return this.report.sections
        .filter((s) => this.reportInclude[s.key])
        .map((s) => `===== ${s.label} =====\n${s.text}`)
        .join("\n\n\n");
    },
    // Copy to clipboard. Uses the async Clipboard API in secure contexts (https/localhost)
    // and falls back to a hidden-textarea execCommand for plain-http LAN access.
    async copyText(text, label) {
      const val = text || "";
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(val);
        } else {
          const ta = document.createElement("textarea");
          ta.value = val;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.focus();
          ta.select();
          const ok = document.execCommand("copy");
          document.body.removeChild(ta);
          if (!ok) throw new Error("execCommand copy failed");
        }
        this.toast((label || "Text") + " copied to clipboard.");
      } catch (e) {
        this.toast("Copy failed - select the text and copy manually.", true);
      }
    },
    async rollbackTo(hash, short) {
      if (!confirm("Roll back to " + (short || hash) + "? This re-renders and reapplies.")) return;
      try { await api.rollback(hash); await this.loadAll(); this.toast("Rolled back."); }
      catch (e) { this.toast(this.errText(e), true); }
    },

    // ---- settings ----
    // Protocol focus: 'ipv4' (only) / 'both' / 'ipv6' (only). Drives which
    // protocol's settings the whole UI shows; reload rules in case any were
    // rejected by the backend's IPv6 gate when leaving an IPv6 mode.
    async setProtocolMode(mode) {
      try {
        this.settings = await api.patchSettings({ protocol_mode: mode });
        this.refreshStatus();  // light the Commit badge now, not on the next 5s status poll
        await this.loadRules();
        // Enabling IPv6 defaults WAN to SLAAC and seeds DNS, so refresh interfaces too.
        try { this.interfaces = await api.interfaces(); } catch (e) {}
      }
      catch (e) { this.toast(this.errText(e), true); }
    },
    async setNat(val) {
      try { this.settings = await api.patchSettings({ nat_enabled: val }); await this.refreshStatus(); }
      catch (e) { this.toast(this.errText(e), true); }
    },
    // IPv6 feature masters (shown under Protocol when IPv6 is on). PD reveal changes the
    // Interfaces controls + auto rules, so reload both; NAT66 only affects rendering.
    async setIpv6Pd(val) {
      try { this.settings = await api.patchSettings({ ipv6_pd_enabled: val }); this.refreshStatus(); await this.loadRules(); try { this.interfaces = await api.interfaces(); } catch (e) {} }
      catch (e) { this.toast(this.errText(e), true); }
    },
    async setIpv6Nat(val) {
      try { this.settings = await api.patchSettings({ ipv6_nat_enabled: val }); await this.refreshStatus(); }
      catch (e) { this.toast(this.errText(e), true); }
    },
    // NAT64 (Jool): a toggle plus the prefix / pool4 / DNS64 text fields (saved together).
    async setNat64(val) {
      try { this.settings = await api.patchSettings({ nat64_enabled: val }); await this.refreshStatus(); }
      catch (e) { this.toast(this.errText(e), true); }
    },
    async saveNat64() {
      try {
        this.settings = await api.patchSettings({
          nat64_prefix: this.settings.nat64_prefix, nat64_pool4: this.settings.nat64_pool4,
          nat64_dns64: this.settings.nat64_dns64,
        });
        await this.refreshStatus();
        this.toast("Saved.");
      } catch (e) { this.toast(this.errText(e), true); }
    },
    // DHCP scope mode: 'server' shows the pool fields, 'relay' shows the upstream server.
    // Clear the now-hidden side so a stale value can't trip the relay/server validator.
    setDhcpMode(s, mode) {
      s.mode = mode;
      if (mode === 'relay') {
        s.range_start = ''; s.range_end = ''; s.gateway = ''; s.dns = '';
        s.ipv6_range_start = ''; s.ipv6_range_end = '';
      } else {
        s.relay_server = '';
      }
    },
    async setSsh(val) {
      // The settings PATCH syncs the SSH auto rules; reload rules so the group updates.
      try { this.settings = await api.patchSettings({ ssh_enabled: val }); this.refreshStatus(); await this.loadRules(); }
      catch (e) { this.toast(this.errText(e), true); }
    },
    async setZones(val) {
      // UI-only toggle for the Zones page + sidebar entry. If turning it off while the
      // Zones page is open, fall back to Rules so we are not left on a now-hidden view.
      try {
        this.settings = await api.patchSettings({ zones_enabled: val });
        this.refreshStatus();
        if (!val && this.view === "zones") this.setView("rules");
      } catch (e) { this.toast(this.errText(e), true); }
    },
    sshListensOn(name) {
      return (this.settings.ssh_listen || []).includes(name);
    },
    async toggleSshListen(name) {
      const cur = this.settings.ssh_listen || [];
      const next = cur.includes(name) ? cur.filter(n => n !== name) : [...cur, name];
      try { this.settings = await api.patchSettings({ ssh_listen: next }); this.refreshStatus(); await this.loadRules(); }
      catch (e) { this.toast(this.errText(e), true); }
    },
    async saveTimeout() {
      try { this.settings = await api.patchSettings({ commit_confirm_timeout: parseInt(this.settings.commit_confirm_timeout) }); await this.refreshStatus(); this.toast("Saved."); }
      catch (e) { this.toast(this.errText(e), true); }
    },

    // ---- resource editors (interfaces/dhcp/dns/routes) ----
    async loadResource(kind) {
      this[kind] = await api[kind]();
      if (kind === "interfaces") {
        try { this.devices = await api.deviceList(); } catch (e) { this.devices = []; }
        try { this.liveV6 = (await api.interfaceAddrs()).addrs || {}; } catch (e) { this.liveV6 = {}; }
      }
      if (kind === "dns") this.sortDns();
    },
    // Order the DNS table: upstreams first, then host records sorted alphabetically
    // by their record Type (A, AAAA, CNAME, MX, PTR, TXT), then IPv6-client-DNS.
    // Stable, so ties keep their original order. Display ordering only; on the next
    // Save the sorted order persists.
    sortDns() {
      const rank = { upstream: 0, host: 1, client6: 2 };
      this.dns.sort((a, b) => {
        const ka = rank[a.type] ?? 1, kb = rank[b.type] ?? 1;
        if (ka !== kb) return ka - kb;
        if (a.type === 'host' && (a.record || '') !== (b.record || ''))
          return (a.record || '') < (b.record || '') ? -1 : 1;
        return 0;
      });
    },
    // First live global IPv6 address (CIDR) the interface learned via SLAAC/DHCPv6,
    // keyed by logical name; '' when none yet (or in dev mode where ip is unavailable).
    liveIpv6(i) { return (this.liveV6[i.name] || [])[0] || ''; },
    // Devices selectable for row `idx`: all kernel NICs minus those already
    // chosen by OTHER rows (so a device can't be assigned to two interfaces).
    devicesFor(idx) {
      const used = new Set(
        this.interfaces.filter((_, i) => i !== idx).map((r) => r.device).filter(Boolean)
      );
      return this.devices.filter((d) => !used.has(d.device));
    },
    async autodetectInterfaces() {
      if (!confirm("Replace the interface list with every detected NIC "
        + "(1st = WAN, 2nd = LAN, rest = OPT1, OPT2, ...)? Apply afterward to make it live."))
        return;
      try {
        this.interfaces = await api.autodetect();
        this.devices = await api.deviceList();
        await this.refreshStatus();
        this.toast("Interfaces populated from system NICs (staged). Review, then Apply.");
      } catch (e) {
        this.toast(this.errText(e), true);
      }
    },
    addRow(kind, template) { this[kind].push({ ...template }); if (kind === "dns") this.sortDns(); },
    removeRow(kind, idx) { this[kind].splice(idx, 1); },
    // DHCP client toggle for an interface: stored as ipv4_address === 'dhcp'.
    isDhcp(i) { return (i.ipv4_address || '').trim().toLowerCase() === 'dhcp'; },
    toggleDhcp(i) { i.ipv4_address = this.isDhcp(i) ? '' : 'dhcp'; },

    // IPv6 addressing mode for an interface, derived from ipv6_address:
    // '' = off, 'slaac' / 'dhcp' = the auto modes, a CIDR = static. A chosen
    // 'static' with no address yet has nothing in ipv6_address, so a transient
    // _v6mode remembers the choice (like _pfx for CIDR) - otherwise picking static
    // would snap straight back to 'off' before the address box appears. saveResource
    // strips underscore keys before the PUT.
    ipv6Mode(i) {
      const v = (i.ipv6_address || '').trim().toLowerCase();
      if (v === 'slaac' || v === 'dhcp' || v === 'pd') return v;
      if (v !== '') return 'static';      // a real CIDR
      return i._v6mode || 'off';          // empty: fall back to the remembered choice
    },
    isIpv6Static(i) { return this.ipv6Mode(i) === 'static'; },
    // True for an uplink mode (slaac/dhcp) - the only modes that can request a PD.
    isIpv6Uplink(i) { const m = this.ipv6Mode(i); return m === 'slaac' || m === 'dhcp'; },
    // Switching modes rewrites ipv6_address: the auto modes (slaac/dhcp/pd) store their
    // keyword, 'off' clears it, and 'static' clears any leftover keyword so the CIDR box
    // starts empty (the user then types a full 2001:db8::1/64). _v6mode keeps the
    // dropdown on the chosen mode even while the static address is still blank.
    setIpv6Mode(i, mode) {
      if (mode === 'slaac' || mode === 'dhcp' || mode === 'pd') {
        i.ipv6_address = mode;
      } else if (mode === 'static') {
        const v = (i.ipv6_address || '').trim().toLowerCase();
        if (v === 'slaac' || v === 'dhcp' || v === 'pd') i.ipv6_address = '';  // drop keyword; keep a real CIDR
      } else {
        i.ipv6_address = '';
      }
      i._v6mode = mode;
      // Gateway and RA only apply to a static prefix; clear them otherwise.
      if (mode !== 'static') { i.ipv6_gateway = ''; i.ipv6_ra = false; }
      // The PD size hint only applies to an uplink requesting a delegation.
      if (mode !== 'slaac' && mode !== 'dhcp') i.ipv6_pd_hint = '';
    },

    // Split/combine a CIDR (e.g. "10.0.0.0/24") across an address text box and a
    // prefix-length pull-down. Shared by Interfaces (ipv4_address) and NAT (network).
    // The combined "ip/prefix" string stays the source of truth; a chosen prefix is
    // remembered on a transient _pfx so picking the mask before typing the address
    // is not lost (saveResource strips underscore keys before the PUT). 'dhcp' /
    // empty read back as no address, and the field stays empty (never a bare "/32")
    // until an address is actually typed.
    // Family of a CIDR field, derived from its name: ipv6_address -> v6 (max /128,
    // default /64), anything else -> v4 (max /32, default /32). The remembered prefix is
    // kept on a field-specific transient so v4 and v6 on the same row never collide.
    _cidrV6(field) { return (field || '').includes('ipv6'); },
    _cidrMax(field) { return this._cidrV6(field) ? 128 : 32; },
    _cidrDefaultPfx(field) { return this._cidrV6(field) ? '64' : '32'; },
    _pfxKey(field) { return '_pfx_' + field; },
    cidrIp(obj, field) {
      const v = (obj[field] || '').trim();
      if (!v || ['dhcp', 'slaac', 'pd'].includes(v.toLowerCase())) return '';
      return v.split('/')[0];
    },
    cidrPrefix(obj, field) {
      const p = (obj[field] || '').trim().split('/');
      if (p.length > 1 && p[1]) return p[1];
      return obj[this._pfxKey(field)] || this._cidrDefaultPfx(field);
    },
    setCidrIp(obj, field, ip) {
      ip = (ip || '').trim();
      // Accept a pasted CIDR like "132.235.205.76/26" or "2001:db8::1/64": peel the
      // prefix off into the mask pull-down instead of leaving it in the address box. A
      // valid /1.. up to the family max moves to the transient AND the combined field so
      // the dropdown reflects it; a bogus prefix is just stripped, keeping the box clean.
      if (ip.includes('/')) {
        const parts = ip.split('/');
        ip = parts[0].trim();
        const pfx = (parts[1] || '').trim();
        if (/^\d+$/.test(pfx) && +pfx >= 1 && +pfx <= this._cidrMax(field)) {
          obj[this._pfxKey(field)] = pfx;
          obj[field] = ip ? ip + '/' + pfx : '';
          return;
        }
      }
      obj[field] = ip ? ip + '/' + this.cidrPrefix(obj, field) : '';
    },
    setCidrPrefix(obj, field, prefix) {
      obj[this._pfxKey(field)] = prefix;
      const ip = this.cidrIp(obj, field);
      if (ip) obj[field] = ip + '/' + prefix;
    },
    async saveResource(kind) {
      const put = { interfaces: api.putInterfaces, dhcp: api.putDhcp, dns: api.putDns, routes: api.putRoutes, portforwards: api.putPortforwards, natmasq: api.putNatmasq, nptv6: api.putNptv6 }[kind];
      try {
        // Drop transient UI-only keys (e.g. _pfx) - the models are extra="forbid".
        const payload = this[kind].map((row) =>
          Object.fromEntries(Object.entries(row).filter(([k]) => !k.startsWith("_"))));
        this[kind] = await put(payload);
        // Interfaces / DHCP saves trigger the backend auto-rule sync (add/remove
        // DHCP / SLAAC / DHCPv6 / server rules), so reload rules to refresh the
        // Auto-generated group immediately instead of waiting for the status poll.
        if (kind === "interfaces" || kind === "dhcp") await this.loadRules();
        await this.refreshStatus();
        // Tell the truth: only claim it's staged when the save actually changed
        // the committed config. Otherwise the "saved (staged)" toast contradicts a
        // Commit button that (correctly) stays dark because nothing differs.
        this.toast(this.cfg.dirty
          ? kind + " saved and staged - click Commit to apply."
          : kind + " saved, but nothing changed - nothing to commit.");
      }
      catch (e) { this.toast(this.errText(e), true); }
    },

    // In-app Network Conventions window: an Alpine-driven floating panel that is
    // draggable by its title bar and resizable via CSS (resize: both) - lives inside
    // the app GUI, not a separate browser window/tab. Centered on first open.
    openConventions() {
      if (!this._convPlaced) {
        this.convX = Math.max(20, Math.round((window.innerWidth - 720) / 2));
        this.convY = 76;
        this._convPlaced = true;
      }
      this.convOpen = true;
    },
    convDragStart(e) {
      e.preventDefault();
      const dx = e.clientX - this.convX, dy = e.clientY - this.convY;
      const move = (ev) => { this.convX = ev.clientX - dx; this.convY = ev.clientY - dy; };
      const up = () => { removeEventListener("mousemove", move); removeEventListener("mouseup", up); };
      addEventListener("mousemove", move);
      addEventListener("mouseup", up);
    },

    // Live kernel routing table for the read-only "Effective routes" panel.
    // DNS Value field: placeholder + hint adapt to the entry kind and record type.
    dnsValuePlaceholder(d) {
      if (d.type === 'client6') return '2001:4860:4860::8888';
      if (d.type === 'upstream') return d.record === 'AAAA' ? '2001:4860:4860::8888' : '8.8.8.8';
      switch (d.record) {
        case 'A': return '10.0.0.5';
        case 'AAAA': return '2001:db8::5';
        case 'CNAME': return 'target.lab';
        case 'MX': return 'mail.lab';
        case 'TXT': return 'v=spf1 -all';
        case 'PTR': return 'host.lab';
        default: return '';
      }
    },
    dnsValueHint(d) {
      if (d.type !== 'host') return 'A bare DNS server IP address.';
      if (d.record === 'A' || d.record === 'AAAA') return 'The IP address this name resolves to.';
      if (d.record === 'TXT') return 'Arbitrary text value.';
      return 'The target hostname.';
    },
    async loadEffectiveRoutes() {
      try { this.effectiveRoutes = (await api.routesTable()).entries || []; }
      catch (e) { this.effectiveRoutes = []; }
    },
    // Live routes filtered by the protocol focus: IPv6 routes only when IPv6 is in
    // scope, IPv4 routes only when IPv4 is in scope (an entry with no family is v4).
    visibleRoutes() {
      return this.effectiveRoutes.filter(r =>
        r.family === 'ipv6' ? this.settings.ipv6_enabled : this.settings.ipv4_enabled);
    },

    setView(v) {
      this.view = v;
      if (v === "zones") this.loadZones();
      if (v === "observe") this.loadObserve();
      if (v === "reports") this.loadReport();
      if (v === "interfaces") this.loadResource("interfaces");
      if (v === "dhcp") this.loadResource("dhcp");
      if (v === "dns") this.loadResource("dns");
      if (v === "routes") { this.loadResource("routes"); this.loadEffectiveRoutes(); }
      if (v === "nat") { this.loadResource("portforwards"); this.loadResource("natmasq"); this.loadResource("nptv6"); }
    },

    toast(msg, err = false) {
      this.toastMsg = msg;
      this.toastErr = err;
      clearTimeout(this._toastTimer);
      this._toastTimer = setTimeout(() => { this.toastMsg = null; }, 4000);
    },
  };
}

window.izzyApp = izzyApp;
