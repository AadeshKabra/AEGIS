import { useState, useMemo } from "react";
import {
  Shield,
  ChevronLeft,
  ChevronRight,
  Calendar,
  LayoutDashboard,
  Server,
  FileText,
  AlertTriangle,
  Clock,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Download,
  ArrowUpRight,
  Activity,
} from "lucide-react";
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";

// ─── Theme + helpers ─────────────────────────────────────────────────────────
const TIER_COLORS = { CRITICAL: { bg: "#FEE2E2", text: "#991B1B", border: "#EF4444", dot: "#DC2626" }, HIGH: { bg: "#FFF7ED", text: "#9A3412", border: "#F97316", dot: "#EA580C" }, MEDIUM: { bg: "#FFFBEB", text: "#92400E", border: "#F59E0B", dot: "#D97706" }, LOW: { bg: "#F0FDF4", text: "#166534", border: "#22C55E", dot: "#16A34A" } };
const SLA_COLORS = { ON_TRACK: { bg: "#F0FDF4", text: "#166534" }, AT_RISK: { bg: "#FFFBEB", text: "#92400E" }, OVERDUE: { bg: "#FEE2E2", text: "#991B1B" } };
const ZONE_LABELS = { internet_facing: "Internet facing", dmz: "DMZ", internal: "Internal", isolated: "Isolated" };
const fmt = (n) => typeof n === "number" ? (n * 100).toFixed(1) + "%" : "—";
const daysSince = (d) => { if (!d) return null; const diff = Math.floor((new Date() - new Date(d)) / 86400000); return diff; };

const Badge = ({ tier }) => { const c = TIER_COLORS[tier] || TIER_COLORS.MEDIUM; return <span style={{ background: c.bg, color: c.text, fontSize: 10, fontWeight: 600, padding: "2px 8px", borderRadius: 6, whiteSpace: "nowrap" }}>{tier}</span>; };
const KevBadge = () => <span style={{ background: "#FEE2E2", color: "#991B1B", fontSize: 9, fontWeight: 600, padding: "2px 6px", borderRadius: 6, marginLeft: 4 }}>KEV</span>;
const SlaBadge = ({ status }) => { const c = SLA_COLORS[status] || SLA_COLORS.ON_TRACK; const label = status === "ON_TRACK" ? "On track" : status === "AT_RISK" ? "At risk" : "Overdue"; return <span style={{ background: c.bg, color: c.text, fontSize: 9, fontWeight: 600, padding: "2px 6px", borderRadius: 6 }}>{label}</span>; };

const ShieldLogo = ({ size = 22 }) => (
  <svg width={size} height={size * 1.2} viewBox="0 0 60 72" fill="none">
    <path d="M6 8L54 8Q56 8 56 10L56 46Q56 62 30 70Q4 62 4 46L4 10Q4 8 6 8Z" stroke="currentColor" strokeWidth="3" fill="none" />
    <polyline points="22,38 28,46 42,28" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" fill="none" />
  </svg>
);

// ─── Layout ──────────────────────────────────────────────────────────────────
const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "calendar", label: "Calendar", icon: Calendar },
  { id: "systems", label: "Systems", icon: Server },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "tools", label: "Tools", icon: Shield },
];

const Navbar = ({ page, setPage }) => (
  <nav style={{ display: "flex", alignItems: "center", gap: 24, padding: "14px 24px", borderBottom: "1px solid #E5E5E5", background: "#fff", position: "sticky", top: 0, zIndex: 50 }}>
    <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 16, letterSpacing: 2, cursor: "pointer" }} onClick={() => setPage("dashboard")}>
      <ShieldLogo size={18} /> AEGIS
    </div>
    <div style={{ display: "flex", gap: 4, marginLeft: "auto" }}>
      {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
        <button key={id} onClick={() => setPage(id)} style={{ display: "flex", alignItems: "center", gap: 6, padding: "6px 14px", borderRadius: 8, border: "none", background: page === id ? "#F3F4F6" : "transparent", color: page === id ? "#111" : "#888", fontSize: 13, fontWeight: page === id ? 500 : 400, cursor: "pointer", transition: "all 0.15s" }}>
          <Icon size={14} /> {label}
        </button>
      ))}
    </div>
  </nav>
);

// ─── Dashboard page ──────────────────────────────────────────────────────────
const MetricCard = ({ label, value, sub, color }) => (
  <div style={{ background: "#FAFAFA", borderRadius: 10, padding: "16px 18px" }}>
    <div style={{ fontSize: 11, color: "#888", textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 4 }}>{label}</div>
    <div style={{ fontSize: 24, fontWeight: 600, color: color || "#111" }}>{value}</div>
    {sub && <div style={{ fontSize: 11, color: "#999", marginTop: 2 }}>{sub}</div>}
  </div>
);

const DashboardPage = ({ data }) => {
  const ra = data.risk_assessment || [];
  const tiers = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  ra.forEach(v => { tiers[v.risk_tier] = (tiers[v.risk_tier] || 0) + 1; });
  const kevCount = ra.filter(v => v.kev_listed).length;
  const top = [...ra].sort((a, b) => (b.composite_score || 0) - (a.composite_score || 0)).slice(0, 5);

  const pieData = Object.keys(tiers).map(k => ({ name: k, value: tiers[k] })).filter(d => d.value > 0);

  const systems = data.systems || [];
  const plan = data.upgrade_plan || {};
  const totalUpgrades = (plan.phases || []).reduce((acc, p) => acc + (p.upgrades || []).length, 0);

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, marginBottom: 16 }}>
        <MetricCard label="Systems" value={systems.length} sub="In inventory" />
        <MetricCard label="Vulnerabilities" value={data.vulnerabilities?.length || 0} sub="Matched / seeded" />
        <MetricCard label="KEV listed" value={kevCount} sub="Known exploited" color="#991B1B" />
        <MetricCard label="Upgrades" value={totalUpgrades} sub={`Across ${(plan.phases || []).length} phase(s)`} />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.1fr 1fr", gap: 14 }}>
        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 16 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
            <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8 }}><Activity size={16} /> Risk tiers</div>
            <div style={{ fontSize: 12, color: "#888" }}>{(plan.generated_date || plan.generated_at || "").toString()}</div>
          </div>
          <div style={{ height: 250 }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={2}>
                  {pieData.map((entry, idx) => (
                    <Cell key={idx} fill={(TIER_COLORS[entry.name] || TIER_COLORS.MEDIUM).dot} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 16 }}>
          <div style={{ fontWeight: 600, display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}><AlertTriangle size={16} /> Top risks</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {top.map((v, i) => (
              <div key={i} style={{ display: "flex", gap: 12, padding: 10, borderRadius: 10, border: "1px solid #EEE" }}>
                <div style={{ minWidth: 72 }}>
                  <Badge tier={v.risk_tier} />
                  {v.kev_listed && <KevBadge />}
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{v.cve_id} <span style={{ color: "#777", fontWeight: 500 }}>on {v.affected_system}</span></div>
                  <div style={{ color: "#666", fontSize: 12, marginTop: 2 }}>{v.affected_software}</div>
                  <div style={{ color: "#999", fontSize: 11, marginTop: 4 }}>{(v.justification || "").toString().slice(0, 160)}</div>
                </div>
                <div style={{ textAlign: "right", minWidth: 70 }}>
                  <div style={{ fontWeight: 700 }}>{(v.composite_score || 0).toFixed(1)}</div>
                  <div style={{ fontSize: 11, color: "#999" }}>score</div>
                </div>
              </div>
            ))}
            {!top.length && <div style={{ color: "#777", fontSize: 13 }}>No risk assessment results yet.</div>}
          </div>
        </div>
      </div>
    </div>
  );
};

// ─── Calendar page (demo-focused, realistic current time) ────────────────────
const CalendarPage = ({ data }) => {
  const plan = data.upgrade_plan || {};
  const phases = plan.phases || [];
  const events = phases.flatMap((p) => {
    const phaseEvent = p.scheduled_date
      ? [{
          date: p.scheduled_date,
          title: `AEGIS maintenance window (Phase ${p.phase})`,
          kind: "aegis_phase",
          time: p.time_range || "02:00–06:00",
        }]
      : [];
    const upgrades = (p.upgrades || []).map((u) => ({
      date: u.scheduled_date || p.scheduled_date,
      title: `AEGIS: Patch ${u.system}`,
      system: u.system,
      cve_id: u.cve_id,
      tier: u.risk_tier,
      time: p.time_range || "02:00–06:00",
      kind: "aegis_upgrade",
    }));
    return [...phaseEvent, ...upgrades];
  }).filter(e => e.date);

  const now = new Date();
  const [cursor, setCursor] = useState(new Date(now.getFullYear(), now.getMonth(), 1));

  // Demo: realistic security/dev team events
  const teamEvents = useMemo(() => {
    const y = cursor.getFullYear();
    const m = cursor.getMonth();
    const iso = (d) => new Date(y, m, d).toISOString().slice(0, 10);
    return [
      { date: iso(2), title: "Weekly vuln triage", team: "Security", time: "09:30–10:15", kind: "sec" },
      { date: iso(4), title: "Patch window planning", team: "Security+IT", time: "14:00–14:45", kind: "sec" },
      { date: iso(6), title: "On-call handoff", team: "Platform", time: "10:00–10:15", kind: "dev" },
      { date: iso(10), title: "Change Advisory Board (CAB)", team: "IT Ops", time: "16:00–17:00", kind: "ops" },
      { date: iso(13), title: "Incident tabletop exercise", team: "Security", time: "11:00–12:00", kind: "sec" },
      { date: iso(18), title: "Sprint planning", team: "Dev", time: "13:00–14:30", kind: "dev" },
      { date: iso(22), title: "Release train", team: "Dev+Ops", time: "15:00–16:00", kind: "ops" },
      { date: iso(27), title: "Threat intel sync", team: "Security", time: "10:30–11:00", kind: "sec" },
    ];
  }, [cursor]);

  const allEvents = useMemo(() => {
    return [...events, ...teamEvents];
  }, [events, teamEvents]);

  const monthLabel = cursor.toLocaleString(undefined, { month: "long", year: "numeric" });
  const startDay = new Date(cursor.getFullYear(), cursor.getMonth(), 1).getDay();
  const daysInMonth = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 0).getDate();
  const cells = [];
  for (let i = 0; i < startDay; i++) cells.push(null);
  for (let d = 1; d <= daysInMonth; d++) cells.push(new Date(cursor.getFullYear(), cursor.getMonth(), d));

  const byDay = useMemo(() => {
    const m = new Map();
    for (const ev of allEvents) {
      const key = String(ev.date);
      if (!m.has(key)) m.set(key, []);
      m.get(key).push(ev);
    }
    return m;
  }, [allEvents]);

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 12 }}>
        <div style={{ fontWeight: 700, fontSize: 18, display: "flex", alignItems: "center", gap: 10 }}>
          <Calendar size={18} /> {monthLabel}
          <span style={{ fontSize: 12, fontWeight: 500, color: "#777" }}>
            • now {now.toLocaleString()}
          </span>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            onClick={() => setCursor(new Date(cursor.getFullYear(), cursor.getMonth() - 1, 1))}
            style={{ border: "1px solid #E5E5E5", background: "#fff", color: "#111", borderRadius: 10, padding: "8px 10px", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}
            aria-label="Previous month"
            title="Previous month"
          >
            <ChevronLeft size={16} color="#111" />
          </button>
          <button
            onClick={() => setCursor(new Date(cursor.getFullYear(), cursor.getMonth() + 1, 1))}
            style={{ border: "1px solid #E5E5E5", background: "#fff", color: "#111", borderRadius: 10, padding: "8px 10px", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}
            aria-label="Next month"
            title="Next month"
          >
            <ChevronRight size={16} color="#111" />
          </button>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(7, 1fr)", gap: 8 }}>
        {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((d) => (
          <div key={d} style={{ fontSize: 11, color: "#777", textTransform: "uppercase", letterSpacing: 0.5, padding: "6px 8px" }}>{d}</div>
        ))}
        {cells.map((date, idx) => {
          if (!date) return <div key={idx} style={{ height: 96 }} />;
          const iso = date.toISOString().slice(0, 10);
          const todays = iso === now.toISOString().slice(0, 10);
          const evs = (byDay.get(iso) || []).slice().sort((a, b) => {
            const pri = (k) => (k === "aegis_phase" ? 0 : k === "aegis_upgrade" ? 1 : 2);
            return pri(a.kind) - pri(b.kind);
          });
          return (
            <div key={idx} style={{ border: "1px solid #EEE", borderRadius: 12, padding: 10, height: 96, background: todays ? "#F3F4F6" : "#fff", overflow: "hidden" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ fontWeight: 700, fontSize: 12 }}>{date.getDate()}</div>
                {todays && <div style={{ fontSize: 10, color: "#555" }}>Today</div>}
              </div>
              <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 6 }}>
                {evs.slice(0, 2).map((e, i) => {
                  const c =
                    e.kind === "aegis_phase"
                      ? { dot: "#111" }
                      : e.kind === "aegis_upgrade"
                      ? (TIER_COLORS[e.tier] || TIER_COLORS.MEDIUM)
                      : e.kind === "sec"
                      ? { dot: "#2563EB" }
                      : e.kind === "dev"
                      ? { dot: "#7C3AED" }
                      : { dot: "#059669" };
                  return (
                    <div key={i} style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 10, color: "#444" }}>
                      <span style={{ width: 8, height: 8, borderRadius: 999, background: c.dot }} />
                      <span style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                        {e.kind === "aegis_upgrade" ? e.title : e.title}
                      </span>
                    </div>
                  );
                })}
                {evs.length > 2 && <div style={{ fontSize: 10, color: "#777" }}>+{evs.length - 2} more</div>}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

// ─── Systems page (dependency graph + details) ───────────────────────────────
const SystemsPage = ({ data }) => {
  const systems = data.systems || [];
  const deps = data.dependencies || [];
  const [selected, setSelected] = useState(systems[0]?.name || "");

  const nodes = useMemo(() => {
    const out = systems.map((s) => ({ id: s.name, tier: "MEDIUM" }));
    const bySystem = {};
    (data.risk_assessment || []).forEach((r) => {
      const sys = r.affected_system;
      bySystem[sys] = bySystem[sys] || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      bySystem[sys][r.risk_tier] = (bySystem[sys][r.risk_tier] || 0) + 1;
    });
    return out.map((n) => {
      const t = bySystem[n.id] || {};
      const tier = t.CRITICAL ? "CRITICAL" : t.HIGH ? "HIGH" : t.MEDIUM ? "MEDIUM" : t.LOW ? "LOW" : "MEDIUM";
      return { ...n, tier };
    });
  }, [systems, data.risk_assessment]);

  const edges = useMemo(() => {
    const out = [];
    deps.forEach((d) => {
      (d.depends_on || []).forEach((up) => out.push({ from: d.system, to: up }));
    });
    return out;
  }, [deps]);

  const layout = useMemo(() => {
    // Layered layout: upstream dependencies left, dependents right.
    const width = 980;
    const height = 320;
    const padX = 110;
    const padY = 60;

    const graph = new Map();
    nodes.forEach((n) => graph.set(n.id, []));
    deps.forEach((d) => {
      const sys = d.system;
      const ups = d.depends_on || [];
      if (!graph.has(sys)) graph.set(sys, []);
      graph.set(sys, ups);
    });

    const levelMemo = new Map();
    const levelOf = (id, path = new Set()) => {
      if (levelMemo.has(id)) return levelMemo.get(id);
      if (path.has(id)) return 0;
      path.add(id);
      const ups = graph.get(id) || [];
      const lvl = ups.length ? 1 + Math.max(...ups.map((u) => levelOf(u, new Set(path)))) : 0;
      levelMemo.set(id, lvl);
      return lvl;
    };

    const levels = nodes.map((n) => ({ id: n.id, level: levelOf(n.id) }));
    const maxLevel = Math.max(0, ...levels.map((x) => x.level));
    const columns = maxLevel + 1;
    const colW = columns > 1 ? (width - padX * 2) / (columns - 1) : 0;

    const byLevel = new Map();
    levels.forEach((x) => {
      if (!byLevel.has(x.level)) byLevel.set(x.level, []);
      byLevel.get(x.level).push(x.id);
    });

    const pos = new Map();
    for (let lvl = 0; lvl <= maxLevel; lvl++) {
      const ids = (byLevel.get(lvl) || []).sort();
      const rows = Math.max(1, ids.length);
      const rowH = rows > 1 ? (height - padY * 2) / (rows - 1) : 0;
      ids.forEach((id, i) => {
        pos.set(id, { x: padX + lvl * colW, y: padY + i * rowH });
      });
    }

    return { width, height, pos };
  }, [nodes, deps]);

  const selectedSys = systems.find((s) => s.name === selected) || systems[0];
  const selectedVulns = (data.risk_assessment || []).filter((v) => v.affected_system === selectedSys?.name);

  return (
    <div style={{ padding: 24 }}>
      <div style={{ fontWeight: 700, fontSize: 18, marginBottom: 12, display: "flex", alignItems: "center", gap: 10 }}>
        <Server size={18} /> Systems
      </div>

      <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff", marginBottom: 12 }}>
        <div style={{ fontWeight: 700, marginBottom: 8, fontSize: 13 }}>Dependency graph</div>
        <svg width="100%" viewBox={`0 0 ${layout.width} ${layout.height}`} style={{ display: "block" }}>
          {edges.map((e, idx) => {
            const a = layout.pos.get(e.from);
            const b = layout.pos.get(e.to);
            if (!a || !b) return null;
            return <line key={idx} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#CBD5E1" strokeWidth="2" />;
          })}
          {nodes.map((n) => {
            const p = layout.pos.get(n.id);
            const c = TIER_COLORS[n.tier] || TIER_COLORS.MEDIUM;
            const isSel = n.id === selected;
            return (
              <g key={n.id} onClick={() => setSelected(n.id)} style={{ cursor: "pointer" }}>
                <rect x={p.x - 110} y={p.y - 22} width="220" height="44" rx="12" fill={isSel ? "#111" : "#fff"} stroke={isSel ? "#111" : c.border} strokeWidth="2" />
                <circle cx={p.x - 90} cy={p.y} r="6" fill={isSel ? "#fff" : c.dot} />
                <text x={p.x - 75} y={p.y + 4} fontSize="13" fontWeight="700" fill={isSel ? "#fff" : "#111"}>
                  {n.id}
                </text>
                <text x={p.x + 90} y={p.y + 4} fontSize="11" textAnchor="end" fill={isSel ? "#E5E7EB" : "#6B7280"}>
                  {n.tier}
                </text>
              </g>
            );
          })}
        </svg>
        <div style={{ fontSize: 11, color: "#666", marginTop: 8 }}>Click a node to inspect.</div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, alignItems: "start" }}>
        <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff" }}>
          <div style={{ fontWeight: 700, marginBottom: 8 }}>{selectedSys?.name}</div>
          <div style={{ fontSize: 12, color: "#666" }}>
            <div>Environment: <b>{selectedSys?.environment}</b></div>
            <div>Criticality: <b>{selectedSys?.criticality}</b></div>
            <div>Owner: <b>{selectedSys?.owner || "—"}</b></div>
            <div>Users affected: <b>{selectedSys?.users_affected || "—"}</b></div>
          </div>
          <div style={{ marginTop: 10, fontSize: 12, color: "#444" }}>
            <div style={{ fontWeight: 700, marginBottom: 6 }}>Software components</div>
            {(selectedSys?.software || []).map((sw, i) => (
              <div key={i} style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", borderTop: i ? "1px solid #F3F4F6" : "none" }}>
                <span>{sw.name}</span>
                <span style={{ color: "#6B7280" }}>{sw.version}</span>
              </div>
            ))}
          </div>
        </div>

        <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff" }}>
          <div style={{ fontWeight: 700, marginBottom: 8 }}>Vulnerabilities (risk)</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {selectedVulns.slice(0, 8).map((v, i) => (
              <div key={i} style={{ border: "1px solid #EEE", borderRadius: 10, padding: 10 }}>
                <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
                  <div style={{ fontWeight: 700, fontSize: 12 }}>{v.cve_id}</div>
                  <Badge tier={v.risk_tier} />
                </div>
                <div style={{ fontSize: 11, color: "#6B7280", marginTop: 4 }}>{v.affected_software}</div>
                <div style={{ fontSize: 11, color: "#6B7280", marginTop: 6 }}>{(v.justification || "").toString().slice(0, 140)}</div>
              </div>
            ))}
            {!selectedVulns.length && <div style={{ color: "#777" }}>No vulnerabilities for this system.</div>}
          </div>
        </div>
      </div>
    </div>
  );
};

// ─── Reports page (buttons wired later to .tex/.pdf endpoints) ───────────────
const ReportsPage = ({ data, onUpdate }) => {
  const sessionId = data.session_id;
  const api = window.location.origin;
  const download = (path) => window.open(`${api}${path}`, "_blank");
  const readPdf = (path) => window.open(`${api}${path}`, "_blank", "noopener,noreferrer");
  const [chat, setChat] = useState([
    { role: "assistant", text: "Tell me a constraint and I’ll replanschedule. Examples: “blackout 2026-04-18”, “can’t do today”, “only one at a time”." },
  ]);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);

  const send = async () => {
    const msg = draft.trim();
    if (!msg || sending) return;
    setDraft("");
    setChat((c) => [...c, { role: "user", text: msg }]);
    setSending(true);
    try {
      const r = await fetch(`${api}/api/replan/${sessionId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: msg }),
      });
      if (!r.ok) throw new Error(await r.text());
      const j = await r.json();
      onUpdate?.({ upgrade_plan: j.upgrade_plan });
      setChat((c) => [...c, { role: "assistant", text: "Done. I updated the plan; check Calendar for the new schedule." }]);
    } catch (e) {
      setChat((c) => [...c, { role: "assistant", text: e instanceof Error ? e.message : String(e) }]);
    } finally {
      setSending(false);
    }
  };
  return (
    <div style={{ padding: 24 }}>
      <div style={{ fontWeight: 700, fontSize: 18, marginBottom: 12, display: "flex", alignItems: "center", gap: 10 }}>
        <FileText size={18} /> Reports
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 12 }}>
        <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff" }}>
          <div style={{ fontWeight: 700, marginBottom: 8 }}>Vulnerability assessment</div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button onClick={() => readPdf(`/api/reports/${sessionId}/vulnerabilities.pdf`)} style={{ border: "1px solid #111", background: "#fff", color: "#111", borderRadius: 10, padding: "10px 12px", cursor: "pointer", display: "flex", alignItems: "center", gap: 8, fontWeight: 700 }}><ExternalLink size={14} /> Read PDF</button>
            <button onClick={() => download(`/api/reports/${sessionId}/vulnerabilities.pdf`)} style={{ border: "1px solid #111", background: "#111", color: "#fff", borderRadius: 10, padding: "10px 12px", cursor: "pointer", display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}><Download size={14} /> Download PDF</button>
          </div>
        </div>
        <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff" }}>
          <div style={{ fontWeight: 700, marginBottom: 8 }}>Upgrade plan</div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button onClick={() => readPdf(`/api/reports/${sessionId}/upgrade-plan.pdf`)} style={{ border: "1px solid #111", background: "#fff", color: "#111", borderRadius: 10, padding: "10px 12px", cursor: "pointer", display: "flex", alignItems: "center", gap: 8, fontWeight: 700 }}><ExternalLink size={14} /> Read PDF</button>
            <button onClick={() => download(`/api/reports/${sessionId}/upgrade-plan.pdf`)} style={{ border: "1px solid #111", background: "#111", color: "#fff", borderRadius: 10, padding: "10px 12px", cursor: "pointer", display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}><Download size={14} /> Download PDF</button>
          </div>
        </div>
      </div>

      <div style={{ marginTop: 12, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
        <div style={{ border: "1px solid #EEE", borderRadius: 12, background: "#fff", overflow: "hidden" }}>
          <div style={{ padding: 12, background: "#FAFAFA", borderBottom: "1px solid #EEE", fontWeight: 800, fontSize: 12 }}>Vulnerability PDF preview</div>
          <iframe
            title="vuln-pdf"
            src={`${api}/api/reports/${sessionId}/vulnerabilities.pdf`}
            style={{ width: "100%", height: 420, border: "none" }}
          />
          <div style={{ padding: 12, fontSize: 12, color: "#6B7280" }}>
            If the preview is blank, install <code>tectonic</code> (`brew install tectonic`) and refresh.
          </div>
        </div>
        <div style={{ border: "1px solid #EEE", borderRadius: 12, background: "#fff", overflow: "hidden" }}>
          <div style={{ padding: 12, background: "#FAFAFA", borderBottom: "1px solid #EEE", fontWeight: 800, fontSize: 12 }}>Upgrade plan PDF preview</div>
          <iframe
            title="plan-pdf"
            src={`${api}/api/reports/${sessionId}/upgrade-plan.pdf`}
            style={{ width: "100%", height: 420, border: "none" }}
          />
          <div style={{ padding: 12, fontSize: 12, color: "#6B7280" }}>
            If the preview is blank, install <code>tectonic</code> (`brew install tectonic`) and refresh.
          </div>
        </div>
      </div>

      <div style={{ marginTop: 12, border: "1px solid #EEE", borderRadius: 12, padding: 14, background: "#fff" }}>
        <div style={{ fontWeight: 800, marginBottom: 10, display: "flex", alignItems: "center", gap: 8 }}>
          <ArrowUpRight size={16} /> Replan / restrategize
        </div>

        <div style={{ border: "1px solid #E5E5E5", borderRadius: 14, overflow: "hidden", opacity: 0.45 }}>
          <div style={{ padding: 12, background: "#FAFAFA", borderBottom: "1px solid #E5E5E5", fontSize: 12, color: "#6B7280" }}>
            Coming soon (disabled for demo).
          </div>
          <div style={{ padding: 12, display: "flex", flexDirection: "column", gap: 10, maxHeight: 260, overflow: "auto" }}>
            {chat.map((m, i) => (
              <div key={i} style={{ display: "flex", justifyContent: m.role === "user" ? "flex-end" : "flex-start" }}>
                <div style={{
                  maxWidth: "80%",
                  padding: "10px 12px",
                  borderRadius: 14,
                  fontSize: 12,
                  lineHeight: 1.4,
                  background: m.role === "user" ? "#111" : "#F3F4F6",
                  color: m.role === "user" ? "#fff" : "#111",
                }}>
                  {m.text}
                </div>
              </div>
            ))}
          </div>
          <div style={{ display: "flex", gap: 10, padding: 12, borderTop: "1px solid #E5E5E5", background: "#fff" }}>
            <input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") send(); }}
              placeholder='e.g. "blackout 2026-04-18"'
              style={{ flex: 1, border: "1px solid #E5E5E5", borderRadius: 12, padding: "10px 12px", fontSize: 12 }}
              disabled
            />
            <button
              onClick={send}
              style={{ border: "1px solid #111", background: "#111", color: "#fff", borderRadius: 12, padding: "10px 12px", cursor: "pointer", fontWeight: 700 }}
              disabled
            >
              {sending ? "…" : "Send"}
            </button>
          </div>
        </div>
      </div>

      <div style={{ marginTop: 14, fontSize: 12, color: "#777" }}>
        Session: <code>{sessionId}</code>
      </div>
    </div>
  );
};

const ToolsPage = ({ data }) => {
  const tools = data.tool_results || {};
  const available = [
    { id: "trivy", name: "Trivy", status: tools.trivy ? "enabled" : "not_run" },
    { id: "semgrep", name: "Semgrep", status: tools.semgrep ? "enabled" : "not_run" },
  ];
  const planned = ["Snyk", "Nessus/Qualys", "SonarQube", "CrowdStrike", "Splunk/SIEM"];

  const Card = ({ title, children, muted }) => (
    <div style={{ border: "1px solid #EEE", borderRadius: 12, padding: 14, background: muted ? "#FAFAFA" : "#fff" }}>
      <div style={{ fontWeight: 800, marginBottom: 8, fontSize: 13, color: muted ? "#9CA3AF" : "#111" }}>{title}</div>
      {children}
    </div>
  );

  const Output = ({ text }) => (
    <pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 12, color: "#E5E7EB", background: "#0B1220", padding: 12, borderRadius: 12, overflow: "auto", maxHeight: 360, lineHeight: 1.35 }}>
      {text}
    </pre>
  );

  const toolText = (t) => {
    if (!t) return "";
    const out = [t.stdout, t.stderr].filter(Boolean).join("\n");
    return out || (t.note ? `(${t.note})` : "");
  };

  return (
    <div style={{ padding: 24 }}>
      <div style={{ fontWeight: 700, fontSize: 18, marginBottom: 12, display: "flex", alignItems: "center", gap: 10 }}>
        <Shield size={18} /> Tools
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
        <Card title="Enabled in demo">
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            {available.map((t) => (
              <div key={t.id} style={{ border: "1px solid #E5E5E5", borderRadius: 999, padding: "6px 10px", fontSize: 12, color: "#111", display: "flex", gap: 8, alignItems: "center" }}>
                <span style={{ width: 8, height: 8, borderRadius: 999, background: t.status === "enabled" ? "#16A34A" : "#9CA3AF" }} />
                <b>{t.name}</b>
                <span style={{ color: "#6B7280" }}>{t.status === "enabled" ? "ran" : "not run"}</span>
              </div>
            ))}
          </div>
          <div style={{ fontSize: 12, color: "#6B7280", marginTop: 10 }}>
            Run them via CLI flags: <code>--trivy</code>, <code>--semgrep</code>
          </div>
        </Card>
        <Card title="Planned (in development)" muted>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
            {planned.map((p) => (
              <div key={p} style={{ border: "1px dashed #D1D5DB", borderRadius: 999, padding: "6px 10px", fontSize: 12, color: "#9CA3AF" }}>
                {p}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, marginTop: 12, alignItems: "start" }}>
        <Card title="Trivy output">
          {tools.trivy ? (
            <Output text={toolText(tools.trivy) || "No output."} />
          ) : (
            <div style={{ color: "#6B7280", fontSize: 12 }}>
              Not run yet. Run: <code>scan vulnerabilities ... --trivy</code>
            </div>
          )}
        </Card>
        <Card title="Semgrep output">
          {tools.semgrep ? (
            <Output text={toolText(tools.semgrep) || "No output."} />
          ) : (
            <div style={{ color: "#6B7280", fontSize: 12 }}>
              Not run yet. Run: <code>scan vulnerabilities ... --semgrep</code>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};

export default function AegisDashboard({ data, onUpdate }) {
  const [page, setPage] = useState("dashboard");

  return (
    <div style={{ minHeight: "100vh", background: "#F6F7F9" }}>
      <Navbar page={page} setPage={setPage} />
      {page === "dashboard" && <DashboardPage data={data} />}
      {page === "calendar" && <CalendarPage data={data} />}
      {page === "systems" && <SystemsPage data={data} />}
      {page === "reports" && <ReportsPage data={data} onUpdate={onUpdate} />}
      {page === "tools" && <ToolsPage data={data} />}
    </div>
  );
}

