import { useState, useMemo } from "react";
import { Shield, ChevronLeft, ChevronRight, Calendar, LayoutDashboard, Server, FileText, AlertTriangle, Clock, ExternalLink, ChevronDown, ChevronUp, Download, ArrowUpRight, Activity } from "lucide-react";
import { PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";

// ─── Sample data (replace with real AEGIS output) ───────────────────────────
const SAMPLE_DATA = {
  generated_date: "2026-04-15",
  summary: "14 upgrades across 4 phases affecting 6 systems. Schedule spans 2026-04-19 to 2026-05-10.",
  risk_assessment: [
    { cve_id: "CVE-2021-44228", affected_system: "regulatory-reporting", affected_software: "log4j 2.14.1", cvss_score: 10.0, composite_score: 9.4, risk_tier: "CRITICAL", kev_listed: true, kev_due_date: "2022-01-04", epss_score: 0.975, epss_percentile: 0.998, network_zone: "internal", data_classification: "restricted", rto_hours: 4, last_patched: "2025-06-10", incident_count: 1, security_incident_count: 1, rollback_count: 0, scores: { cyber_risk: 10, business_impact: 10, regulatory_exposure: 8, exploit_likelihood: 10, blast_radius: 5 }, justification: "Log4Shell on regulatory-reporting is the highest priority — CISA KEV-listed with 97.5% EPSS probability. Handles restricted SOX/SEC-17a-4 data. Must patch within 72 hours." },
    { cve_id: "CVE-2021-44228", affected_system: "analytics-dashboard", affected_software: "log4j 2.14.1", cvss_score: 10.0, composite_score: 9.1, risk_tier: "CRITICAL", kev_listed: true, kev_due_date: "2022-01-04", epss_score: 0.975, epss_percentile: 0.998, network_zone: "internal", data_classification: "internal", rto_hours: 8, last_patched: "2025-09-22", incident_count: 0, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 10, business_impact: 7, regulatory_exposure: 2, exploit_likelihood: 10, blast_radius: 3 }, justification: "Same Log4Shell CVE but lower business impact — internal-only analytics system. Still KEV-listed and must be remediated urgently." },
    { cve_id: "CVE-2021-41773", affected_system: "payment-gateway", affected_software: "apache-httpd 2.4.49", cvss_score: 7.5, composite_score: 8.7, risk_tier: "CRITICAL", kev_listed: false, epss_score: 0.958, epss_percentile: 0.993, network_zone: "dmz", data_classification: "confidential", rto_hours: 1, last_patched: "2025-08-15", incident_count: 3, security_incident_count: 2, rollback_count: 1, scores: { cyber_risk: 9, business_impact: 10, regulatory_exposure: 5, exploit_likelihood: 10, blast_radius: 8 }, justification: "Apache path traversal on DMZ payment-gateway with 50K users. 95.8% EPSS exploitation probability. Confidential cardholder data at risk under PCI-DSS." },
    { cve_id: "CVE-2021-42013", affected_system: "payment-gateway", affected_software: "apache-httpd 2.4.49", cvss_score: 9.8, composite_score: 8.5, risk_tier: "CRITICAL", kev_listed: false, epss_score: 0.942, epss_percentile: 0.991, network_zone: "dmz", data_classification: "confidential", rto_hours: 1, last_patched: "2025-08-15", incident_count: 3, security_incident_count: 2, rollback_count: 1, scores: { cyber_risk: 10, business_impact: 10, regulatory_exposure: 5, exploit_likelihood: 9, blast_radius: 8 }, justification: "Follow-up Apache RCE on the same payment-gateway. Combined with CVE-2021-41773, this system is critically exposed." },
    { cve_id: "CVE-2022-22965", affected_system: "customer-portal", affected_software: "spring-boot 2.5.4", cvss_score: 9.8, composite_score: 7.8, risk_tier: "HIGH", kev_listed: false, epss_score: 0.781, epss_percentile: 0.972, network_zone: "internet_facing", data_classification: "confidential", rto_hours: 2, last_patched: "2025-10-01", incident_count: 1, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 8, business_impact: 9, regulatory_exposure: 6, exploit_likelihood: 8, blast_radius: 5 }, justification: "Spring4Shell on internet-facing customer-portal serving 80K users. High EPSS score with PCI-DSS and GDPR exposure." },
    { cve_id: "CVE-2021-3449", affected_system: "user-database", affected_software: "openssl 1.1.1k", cvss_score: 5.9, composite_score: 6.9, risk_tier: "HIGH", kev_listed: false, epss_score: 0.423, epss_percentile: 0.881, network_zone: "internal", data_classification: "restricted", rto_hours: 0.5, last_patched: "2025-07-20", incident_count: 0, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 6, business_impact: 10, regulatory_exposure: 8, exploit_likelihood: 6, blast_radius: 7 }, justification: "OpenSSL DoS on user-database handling restricted PII for 120K users. Internal network zone reduces exploit likelihood but blast radius is high — 3 downstream systems depend on it." },
    { cve_id: "CVE-2021-3450", affected_system: "payment-gateway", affected_software: "openssl 1.1.1k", cvss_score: 7.4, composite_score: 7.6, risk_tier: "HIGH", kev_listed: false, epss_score: 0.312, epss_percentile: 0.842, network_zone: "dmz", data_classification: "confidential", rto_hours: 1, last_patched: "2025-08-15", incident_count: 3, security_incident_count: 2, rollback_count: 1, scores: { cyber_risk: 8, business_impact: 10, regulatory_exposure: 5, exploit_likelihood: 8, blast_radius: 8 }, justification: "OpenSSL CA certificate bypass on DMZ payment-gateway. Could enable man-in-the-middle attacks on cardholder data." },
    { cve_id: "CVE-2021-3450", affected_system: "customer-portal", affected_software: "openssl 1.1.1k", cvss_score: 7.4, composite_score: 7.1, risk_tier: "HIGH", kev_listed: false, epss_score: 0.312, epss_percentile: 0.842, network_zone: "internet_facing", data_classification: "confidential", rto_hours: 2, last_patched: "2025-10-01", incident_count: 1, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 8, business_impact: 9, regulatory_exposure: 6, exploit_likelihood: 7, blast_radius: 5 }, justification: "Same OpenSSL vulnerability on internet-facing customer-portal. Lower blast radius than payment-gateway." },
    { cve_id: "CVE-2021-3449", affected_system: "customer-portal", affected_software: "openssl 1.1.1k", cvss_score: 5.9, composite_score: 6.4, risk_tier: "HIGH", kev_listed: false, epss_score: 0.423, epss_percentile: 0.881, network_zone: "internet_facing", data_classification: "confidential", rto_hours: 2, last_patched: "2025-10-01", incident_count: 1, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 6, business_impact: 9, regulatory_exposure: 6, exploit_likelihood: 7, blast_radius: 5 }, justification: "OpenSSL DoS on customer-portal. Internet-facing increases exploit likelihood." },
    { cve_id: "CVE-2021-3449", affected_system: "payment-gateway", affected_software: "openssl 1.1.1k", cvss_score: 5.9, composite_score: 6.2, risk_tier: "HIGH", kev_listed: false, epss_score: 0.423, epss_percentile: 0.881, network_zone: "dmz", data_classification: "confidential", rto_hours: 1, last_patched: "2025-08-15", incident_count: 3, security_incident_count: 2, rollback_count: 1, scores: { cyber_risk: 6, business_impact: 10, regulatory_exposure: 5, exploit_likelihood: 7, blast_radius: 8 }, justification: "OpenSSL DoS on payment-gateway. DMZ zone with prior security incidents increases urgency." },
    { cve_id: "CVE-2021-23017", affected_system: "analytics-dashboard", affected_software: "nginx 1.21.3", cvss_score: 7.7, composite_score: 5.2, risk_tier: "MEDIUM", kev_listed: false, epss_score: 0.156, epss_percentile: 0.721, network_zone: "internal", data_classification: "internal", rto_hours: 8, last_patched: "2025-09-22", incident_count: 0, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 7, business_impact: 5, regulatory_exposure: 2, exploit_likelihood: 5, blast_radius: 3 }, justification: "Nginx DNS resolver vulnerability on internal analytics. Lower priority — internal network, no sensitive data, 500 users." },
    { cve_id: "CVE-2021-44142", affected_system: "regulatory-reporting", affected_software: "postgresql-jdbc 42.2.24", cvss_score: 6.5, composite_score: 5.8, risk_tier: "MEDIUM", kev_listed: false, epss_score: 0.089, epss_percentile: 0.612, network_zone: "internal", data_classification: "restricted", rto_hours: 4, last_patched: "2025-06-10", incident_count: 1, security_incident_count: 1, rollback_count: 0, scores: { cyber_risk: 5, business_impact: 7, regulatory_exposure: 7, exploit_likelihood: 4, blast_radius: 5 }, justification: "JDBC vulnerability on regulatory-reporting. Restricted data but low exploit likelihood given internal network position." },
    { cve_id: "CVE-2021-22946", affected_system: "user-database", affected_software: "openssl 1.1.1k", cvss_score: 7.5, composite_score: 5.5, risk_tier: "MEDIUM", kev_listed: false, epss_score: 0.201, epss_percentile: 0.762, network_zone: "internal", data_classification: "restricted", rto_hours: 0.5, last_patched: "2025-07-20", incident_count: 0, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 6, business_impact: 7, regulatory_exposure: 6, exploit_likelihood: 4, blast_radius: 5 }, justification: "Additional OpenSSL issue on user-database. Scheduling in medium phase given internal positioning." },
    { cve_id: "CVE-2021-28957", affected_system: "internal-wiki", affected_software: "confluence 7.13.0", cvss_score: 6.1, composite_score: 3.2, risk_tier: "LOW", kev_listed: false, epss_score: 0.045, epss_percentile: 0.421, network_zone: "isolated", data_classification: "internal", rto_hours: 24, last_patched: "2025-11-05", incident_count: 0, security_incident_count: 0, rollback_count: 0, scores: { cyber_risk: 4, business_impact: 2, regulatory_exposure: 1, exploit_likelihood: 2, blast_radius: 1 }, justification: "Confluence XSS on isolated internal wiki. Minimal risk — VPN-only access, no dependencies, no sensitive data." },
  ],
  systems: [
    { name: "payment-gateway", criticality: "mission-critical", environment: "production", owner: "payments-team", users_affected: 50000, regulatory: ["PCI-DSS", "SOX"], network_zone: "dmz", data_classification: "confidential", rto_hours: 1, last_patched: "2025-08-15", security_incident_count: 2, rollback_count: 1, known_issues: ["TLS 1.0 still enabled for legacy POS terminal compatibility", "Apache mod_lua module enabled but unused — potential attack surface"], software: [{ name: "apache-httpd", version: "2.4.49" }, { name: "openssl", version: "1.1.1k" }, { name: "python", version: "3.9.7" }] },
    { name: "user-database", criticality: "mission-critical", environment: "production", owner: "platform-team", users_affected: 120000, regulatory: ["PCI-DSS", "GDPR", "SOX"], network_zone: "internal", data_classification: "restricted", rto_hours: 0.5, last_patched: "2025-07-20", security_incident_count: 0, rollback_count: 0, known_issues: ["pg_hba.conf allows password auth from legacy app subnet"], software: [{ name: "postgresql", version: "13.4" }, { name: "openssl", version: "1.1.1k" }] },
    { name: "analytics-dashboard", criticality: "high", environment: "production", owner: "data-team", users_affected: 500, regulatory: ["SOX"], network_zone: "internal", data_classification: "internal", rto_hours: 8, last_patched: "2025-09-22", security_incident_count: 0, rollback_count: 0, known_issues: ["Log4j used for server-side logging despite Node.js stack", "No WAF in front of Nginx reverse proxy"], software: [{ name: "nginx", version: "1.21.3" }, { name: "nodejs", version: "16.13.0" }, { name: "log4j", version: "2.14.1" }] },
    { name: "regulatory-reporting", criticality: "mission-critical", environment: "production", owner: "compliance-team", users_affected: 50, regulatory: ["SOX", "SEC-17a-4", "GDPR"], network_zone: "internal", data_classification: "restricted", rto_hours: 4, last_patched: "2025-06-10", security_incident_count: 1, rollback_count: 0, known_issues: ["Still running Log4j 2.14.1 in production", "JDBC connection pool configured without SSL enforcement"], software: [{ name: "spring-boot", version: "2.5.4" }, { name: "log4j", version: "2.14.1" }, { name: "postgresql-jdbc", version: "42.2.24" }] },
    { name: "customer-portal", criticality: "high", environment: "production", owner: "web-team", users_affected: 80000, regulatory: ["PCI-DSS", "GDPR"], network_zone: "internet_facing", data_classification: "confidential", rto_hours: 2, last_patched: "2025-10-01", security_incident_count: 0, rollback_count: 0, known_issues: ["Jackson-databind polymorphic deserialization not restricted", "Session timeout set to 24 hours — excessive for financial portal"], software: [{ name: "apache-tomcat", version: "9.0.50" }, { name: "jackson-databind", version: "2.12.3" }, { name: "openssl", version: "1.1.1k" }] },
    { name: "internal-wiki", criticality: "low", environment: "internal", owner: "it-ops", users_affected: 200, regulatory: [], network_zone: "isolated", data_classification: "internal", rto_hours: 24, last_patched: "2025-11-05", security_incident_count: 0, rollback_count: 0, known_issues: [], software: [{ name: "confluence", version: "7.13.0" }, { name: "openjdk", version: "11.0.12" }] },
  ],
  dependencies: [
    { system: "payment-gateway", depends_on: ["user-database"] },
    { system: "analytics-dashboard", depends_on: ["payment-gateway", "user-database"] },
    { system: "regulatory-reporting", depends_on: ["payment-gateway", "analytics-dashboard", "user-database"] },
    { system: "customer-portal", depends_on: ["payment-gateway", "user-database"] },
    { system: "internal-wiki", depends_on: [] },
    { system: "user-database", depends_on: [] },
  ],
  upgrade_plan: {
    phases: [
      { phase: 1, window: "weekly-saturday", scheduled_date: "2026-04-19", time_range: "02:00–06:00", upgrades: [
        { system: "regulatory-reporting", cve_id: "CVE-2021-44228", action: "Patch log4j 2.14.1 → 2.21.0", risk_tier: "CRITICAL", composite_score: 9.4, kev_listed: true, epss_score: 0.975, sla_status: "ON_TRACK", patch_deadline: "2026-04-18", estimated_downtime: "30 min", rollback_plan: "Revert to log4j 2.14.1 JAR, restart Spring Boot service, validate batch processing.", justification: "Log4Shell on regulatory-reporting is the highest priority — CISA KEV-listed with 97.5% EPSS probability." },
        { system: "analytics-dashboard", cve_id: "CVE-2021-44228", action: "Patch log4j 2.14.1 → 2.21.0", risk_tier: "CRITICAL", composite_score: 9.1, kev_listed: true, epss_score: 0.975, sla_status: "ON_TRACK", patch_deadline: "2026-04-18", estimated_downtime: "15 min", rollback_plan: "Revert log4j JAR, restart Node.js service.", justification: "Same Log4Shell CVE on analytics. KEV-listed, must be patched same window." },
        { system: "payment-gateway", cve_id: "CVE-2021-41773", action: "Patch apache-httpd 2.4.49 → 2.4.62", risk_tier: "CRITICAL", composite_score: 8.7, kev_listed: false, epss_score: 0.958, sla_status: "AT_RISK", patch_deadline: "2026-04-18", estimated_downtime: "20 min", rollback_plan: "Rollback Apache binary, restore httpd.conf backup, restart. System has 1 prior rollback — extra validation required.", justification: "Apache path traversal on DMZ payment-gateway. 95.8% EPSS, 50K affected users." },
      ]},
      { phase: 2, window: "weekly-saturday", scheduled_date: "2026-04-26", time_range: "02:00–06:00", upgrades: [
        { system: "payment-gateway", cve_id: "CVE-2021-42013", action: "Verify apache-httpd 2.4.62 fixes CVE-2021-42013", risk_tier: "CRITICAL", composite_score: 8.5, kev_listed: false, epss_score: 0.942, sla_status: "ON_TRACK", patch_deadline: "2026-04-28", estimated_downtime: "< 5 min", rollback_plan: "N/A — covered by Phase 1 Apache upgrade.", justification: "Follow-up Apache RCE. The Phase 1 Apache upgrade should resolve this — verify and close." },
        { system: "customer-portal", cve_id: "CVE-2022-22965", action: "Patch spring-boot 2.5.4 → 3.2.5", risk_tier: "HIGH", composite_score: 7.8, kev_listed: false, epss_score: 0.781, sla_status: "ON_TRACK", patch_deadline: "2026-04-29", estimated_downtime: "45 min", rollback_plan: "Revert Spring Boot deployment artifact, validate Tomcat connectivity.", justification: "Spring4Shell on internet-facing customer-portal. 80K users with PCI-DSS and GDPR scope." },
        { system: "payment-gateway", cve_id: "CVE-2021-3450", action: "Patch openssl 1.1.1k → 3.0.14", risk_tier: "HIGH", composite_score: 7.6, kev_listed: false, epss_score: 0.312, sla_status: "ON_TRACK", patch_deadline: "2026-04-29", estimated_downtime: "20 min", rollback_plan: "Revert OpenSSL shared library, restart all dependent services.", justification: "OpenSSL CA bypass on DMZ payment-gateway. Enables MITM on cardholder data." },
      ]},
      { phase: 3, window: "weekly-saturday", scheduled_date: "2026-05-03", time_range: "02:00–06:00", upgrades: [
        { system: "user-database", cve_id: "CVE-2021-3449", action: "Patch openssl 1.1.1k → 3.0.14", risk_tier: "HIGH", composite_score: 6.9, kev_listed: false, epss_score: 0.423, sla_status: "ON_TRACK", patch_deadline: "2026-05-09", estimated_downtime: "25 min", rollback_plan: "Revert OpenSSL, restart PostgreSQL, verify streaming replication.", justification: "OpenSSL DoS on user-database. 120K users, restricted data, 3 downstream dependents." },
        { system: "customer-portal", cve_id: "CVE-2021-3450", action: "Patch openssl 1.1.1k → 3.0.14", risk_tier: "HIGH", composite_score: 7.1, kev_listed: false, epss_score: 0.312, sla_status: "ON_TRACK", patch_deadline: "2026-05-09", estimated_downtime: "15 min", rollback_plan: "Revert OpenSSL library, restart Tomcat.", justification: "OpenSSL CA bypass on internet-facing customer-portal." },
        { system: "regulatory-reporting", cve_id: "CVE-2021-44142", action: "Patch postgresql-jdbc 42.2.24 → 42.7.3", risk_tier: "MEDIUM", composite_score: 5.8, kev_listed: false, epss_score: 0.089, sla_status: "ON_TRACK", patch_deadline: "2026-05-15", estimated_downtime: "10 min", rollback_plan: "Revert JDBC driver JAR, restart Spring Boot.", justification: "JDBC vulnerability on regulatory-reporting. Lower exploit likelihood but restricted data." },
      ]},
      { phase: 4, window: "weekly-saturday", scheduled_date: "2026-05-10", time_range: "02:00–06:00", upgrades: [
        { system: "analytics-dashboard", cve_id: "CVE-2021-23017", action: "Patch nginx 1.21.3 → 1.27.0", risk_tier: "MEDIUM", composite_score: 5.2, kev_listed: false, epss_score: 0.156, sla_status: "ON_TRACK", patch_deadline: "2026-05-15", estimated_downtime: "10 min", rollback_plan: "Revert nginx binary and config.", justification: "Nginx DNS resolver on internal analytics. Lowest priority given internal positioning." },
        { system: "internal-wiki", cve_id: "CVE-2021-28957", action: "Patch confluence 7.13.0 → 8.9.1", risk_tier: "LOW", composite_score: 3.2, kev_listed: false, epss_score: 0.045, sla_status: "ON_TRACK", patch_deadline: "2026-07-14", estimated_downtime: "20 min", rollback_plan: "Restore Confluence VM snapshot.", justification: "XSS on isolated internal wiki. VPN-only, no dependencies, no sensitive data." },
      ]},
    ],
  },
};

// ─── Theme + helpers ─────────────────────────────────────────────────────────
const TIER_COLORS = { CRITICAL: { bg: "#FEE2E2", text: "#991B1B", border: "#EF4444", dot: "#DC2626" }, HIGH: { bg: "#FFF7ED", text: "#9A3412", border: "#F97316", dot: "#EA580C" }, MEDIUM: { bg: "#FFFBEB", text: "#92400E", border: "#F59E0B", dot: "#D97706" }, LOW: { bg: "#F0FDF4", text: "#166534", border: "#22C55E", dot: "#16A34A" } };
const SLA_COLORS = { ON_TRACK: { bg: "#F0FDF4", text: "#166534" }, AT_RISK: { bg: "#FFFBEB", text: "#92400E" }, OVERDUE: { bg: "#FEE2E2", text: "#991B1B" } };
const ZONE_LABELS = { internet_facing: "Internet facing", dmz: "DMZ", internal: "Internal", isolated: "Isolated" };
const fmt = (n) => typeof n === "number" ? (n * 100).toFixed(1) + "%" : "—";
const daysSince = (d) => { if (!d) return null; const diff = Math.floor((new Date("2026-04-15") - new Date(d)) / 86400000); return diff; };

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
  const ra = data.risk_assessment;
  const tiers = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  ra.forEach(v => { tiers[v.risk_tier] = (tiers[v.risk_tier] || 0) + 1; });
  const kevCount = ra.filter(v => v.kev_listed).length;
  const totalPhases = data.upgrade_plan.phases.length;
  const allUpgrades = data.upgrade_plan.phases.flatMap(p => p.upgrades);
  const onTrack = allUpgrades.filter(u => u.sla_status === "ON_TRACK").length;
  const slaPercent = Math.round((onTrack / allUpgrades.length) * 100);

  const pieData = Object.entries(tiers).filter(([, v]) => v > 0).map(([name, value]) => ({ name, value }));
  const PIE_COLORS = { CRITICAL: "#DC2626", HIGH: "#EA580C", MEDIUM: "#D97706", LOW: "#16A34A" };

  const systemVulns = {};
  ra.forEach(v => { systemVulns[v.affected_system] = (systemVulns[v.affected_system] || 0) + 1; });
  const barData = Object.entries(systemVulns).sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count }));

  const scoreData = data.upgrade_plan.phases.map(p => ({
    name: `Phase ${p.phase}`,
    date: p.scheduled_date,
    vulns: p.upgrades.length,
    avgScore: +(p.upgrades.reduce((s, u) => s + u.composite_score, 0) / p.upgrades.length).toFixed(1),
  }));

  return (
    <div style={{ padding: "24px 28px", maxWidth: 960, margin: "0 auto" }}>
      <div style={{ marginBottom: 20 }}>
        <h1 style={{ fontSize: 20, fontWeight: 600, margin: 0 }}>Security overview</h1>
        <p style={{ fontSize: 12, color: "#888", margin: "4px 0 0" }}>Generated {data.generated_date} · {ra.length} vulnerabilities across {data.systems.length} systems</p>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 24 }}>
        <MetricCard label="Total vulnerabilities" value={ra.length} sub={`across ${data.systems.length} systems`} />
        <MetricCard label="Critical / High" value={`${tiers.CRITICAL} / ${tiers.HIGH}`} sub="require immediate action" color="#DC2626" />
        <MetricCard label="CISA KEV" value={kevCount} sub="actively exploited" color="#DC2626" />
        <MetricCard label="SLA on track" value={`${slaPercent}%`} sub={`${onTrack} of ${allUpgrades.length} upgrades`} color="#16A34A" />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1.6fr", gap: 16, marginBottom: 24 }}>
        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18 }}>
          <h3 style={{ fontSize: 13, fontWeight: 500, margin: "0 0 12px" }}>Risk distribution</h3>
          <ResponsiveContainer width="100%" height={160}>
            <PieChart>
              <Pie data={pieData} dataKey="value" cx="50%" cy="50%" innerRadius={40} outerRadius={65} paddingAngle={2} stroke="none">
                {pieData.map(entry => <Cell key={entry.name} fill={PIE_COLORS[entry.name]} />)}
              </Pie>
              <Tooltip formatter={(v, name) => [`${v} vulns`, name]} contentStyle={{ fontSize: 12, borderRadius: 8, border: "1px solid #E5E5E5" }} />
            </PieChart>
          </ResponsiveContainer>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, justifyContent: "center", marginTop: 4 }}>
            {Object.entries(tiers).map(([t, c]) => (
              <div key={t} style={{ display: "flex", alignItems: "center", gap: 4, fontSize: 11, color: "#666" }}>
                <div style={{ width: 8, height: 8, borderRadius: "50%", background: PIE_COLORS[t] }} /> {t} ({c})
              </div>
            ))}
          </div>
        </div>
        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18 }}>
          <h3 style={{ fontSize: 13, fontWeight: 500, margin: "0 0 12px" }}>Vulnerabilities by system</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={barData} layout="vertical" margin={{ left: 10, right: 20, top: 0, bottom: 0 }}>
              <XAxis type="number" hide />
              <YAxis type="category" dataKey="name" tick={{ fontSize: 11, fill: "#666" }} width={130} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8, border: "1px solid #E5E5E5" }} />
              <Bar dataKey="count" fill="#3B82F6" radius={[0, 4, 4, 0]} barSize={14} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10, marginBottom: 24 }}>
        {scoreData.map(p => (
          <div key={p.name} style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 10, padding: 14 }}>
            <div style={{ fontSize: 12, fontWeight: 500 }}>{p.name}</div>
            <div style={{ fontSize: 10, color: "#888", margin: "2px 0 8px" }}>{p.date}</div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
              <span style={{ color: "#888" }}>{p.vulns} upgrades</span>
              <span style={{ fontWeight: 500 }}>avg {p.avgScore}</span>
            </div>
          </div>
        ))}
      </div>

      <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18 }}>
        <h3 style={{ fontSize: 13, fontWeight: 500, margin: "0 0 12px" }}>Top vulnerabilities by composite score</h3>
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid #E5E5E5" }}>
                {["CVE", "System", "Score", "Tier", "EPSS", "SLA", "Phase"].map(h => (
                  <th key={h} style={{ textAlign: "left", color: "#888", fontWeight: 400, padding: "8px 10px", fontSize: 11 }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {ra.slice(0, 8).map((v, i) => {
                const phase = data.upgrade_plan.phases.find(p => p.upgrades.some(u => u.cve_id === v.cve_id && u.system === v.affected_system));
                const upgrade = phase?.upgrades.find(u => u.cve_id === v.cve_id && u.system === v.affected_system);
                return (
                  <tr key={i} style={{ borderBottom: "1px solid #F3F4F6" }}>
                    <td style={{ padding: "10px 10px", fontWeight: 500 }}>{v.cve_id}{v.kev_listed && <KevBadge />}</td>
                    <td style={{ padding: "10px 10px", color: "#555" }}>{v.affected_system}</td>
                    <td style={{ padding: "10px 10px", fontWeight: 600 }}>{v.composite_score}</td>
                    <td style={{ padding: "10px 10px" }}><Badge tier={v.risk_tier} /></td>
                    <td style={{ padding: "10px 10px", color: "#555" }}>{fmt(v.epss_score)}</td>
                    <td style={{ padding: "10px 10px" }}><SlaBadge status={upgrade?.sla_status || "ON_TRACK"} /></td>
                    <td style={{ padding: "10px 10px", color: "#555" }}>{phase ? `P${phase.phase}` : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

// ─── Calendar page ───────────────────────────────────────────────────────────
const DAYS_OF_WEEK = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

const CalendarPage = ({ data }) => {
  const [month, setMonth] = useState(3); // April = 3 (0-indexed)
  const [year] = useState(2026);
  const [selectedPhase, setSelectedPhase] = useState(null);

  const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const firstDay = new Date(year, month, 1).getDay();
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const prevDays = new Date(year, month, 0).getDate();

  const calDays = [];
  for (let i = firstDay - 1; i >= 0; i--) calDays.push({ day: prevDays - i, current: false });
  for (let i = 1; i <= daysInMonth; i++) calDays.push({ day: i, current: true });
  const remaining = 42 - calDays.length;
  for (let i = 1; i <= remaining; i++) calDays.push({ day: i, current: false });

  const getEventsForDay = (day, isCurrent) => {
    if (!isCurrent) return [];
    const dateStr = `${year}-${String(month + 1).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
    const events = [];
    data.upgrade_plan.phases.forEach(phase => {
      if (phase.scheduled_date === dateStr) {
        phase.upgrades.forEach(u => {
          events.push({ ...u, phase: phase.phase, window: phase.window, time_range: phase.time_range });
        });
      }
    });
    return events;
  };

  const isToday = (day, isCurrent) => isCurrent && day === 15 && month === 3;

  const phases = data.upgrade_plan.phases;

  return (
    <div style={{ padding: "24px 28px", maxWidth: 960, margin: "0 auto" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <h1 style={{ fontSize: 20, fontWeight: 600, margin: 0 }}>Upgrade calendar</h1>
        <div style={{ display: "flex", gap: 4 }}>
          <button onClick={() => setMonth(m => Math.max(0, m - 1))} style={{ width: 32, height: 32, border: "1px solid #E5E5E5", borderRadius: 8, background: "#fff", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}><ChevronLeft size={14} /></button>
          <div style={{ padding: "6px 16px", fontSize: 14, fontWeight: 500 }}>{months[month]} {year}</div>
          <button onClick={() => setMonth(m => Math.min(11, m + 1))} style={{ width: 32, height: 32, border: "1px solid #E5E5E5", borderRadius: 8, background: "#fff", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}><ChevronRight size={14} /></button>
        </div>
      </div>

      <div style={{ display: "flex", gap: 16, marginBottom: 16, fontSize: 11, color: "#888" }}>
        {Object.entries(TIER_COLORS).map(([tier, c]) => (
          <div key={tier} style={{ display: "flex", alignItems: "center", gap: 4 }}>
            <div style={{ width: 8, height: 8, borderRadius: "50%", background: c.dot }} /> {tier.charAt(0) + tier.slice(1).toLowerCase()}
          </div>
        ))}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(7, 1fr)", gap: 1, background: "#E5E5E5", border: "1px solid #E5E5E5", borderRadius: 12, overflow: "hidden", marginBottom: 20 }}>
        {DAYS_OF_WEEK.map(d => (
          <div key={d} style={{ background: "#FAFAFA", padding: "8px 4px", fontSize: 11, color: "#888", textAlign: "center", fontWeight: 500 }}>{d}</div>
        ))}
        {calDays.map((d, i) => {
          const events = getEventsForDay(d.day, d.current);
          const today = isToday(d.day, d.current);
          return (
            <div key={i} style={{ background: today ? "#EFF6FF" : "#fff", padding: 6, minHeight: 80, opacity: d.current ? 1 : 0.3 }}>
              <div style={{ fontSize: 11, color: today ? "#2563EB" : "#888", fontWeight: today ? 600 : 400, marginBottom: 3 }}>{d.day}</div>
              {events.slice(0, 3).map((evt, j) => {
                const tc = TIER_COLORS[evt.risk_tier] || TIER_COLORS.MEDIUM;
                return <div key={j} style={{ fontSize: 9, padding: "2px 4px", borderRadius: 4, marginBottom: 2, background: tc.bg, color: tc.text, overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis", cursor: "pointer" }} onClick={() => setSelectedPhase(evt.phase)}>{evt.system.replace(/-/g, " ")}</div>;
              })}
              {events.length > 3 && <div style={{ fontSize: 8, color: "#888" }}>+{events.length - 3} more</div>}
            </div>
          );
        })}
      </div>

      <h3 style={{ fontSize: 14, fontWeight: 500, margin: "0 0 12px" }}>Phase schedule</h3>
      {phases.map(phase => {
        const isOpen = selectedPhase === phase.phase;
        return (
          <div key={phase.phase} style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 10, marginBottom: 8, overflow: "hidden" }}>
            <div onClick={() => setSelectedPhase(isOpen ? null : phase.phase)} style={{ display: "flex", alignItems: "center", gap: 10, padding: "12px 16px", cursor: "pointer" }}>
              <div style={{ width: 10, height: 10, borderRadius: "50%", background: TIER_COLORS[phase.upgrades[0]?.risk_tier]?.dot || "#888" }} />
              <span style={{ fontWeight: 500, fontSize: 13 }}>Phase {phase.phase}</span>
              <span style={{ fontSize: 12, color: "#888" }}>{phase.scheduled_date} · {phase.time_range}</span>
              <span style={{ fontSize: 11, color: "#888", marginLeft: "auto" }}>{phase.upgrades.length} upgrades</span>
              {isOpen ? <ChevronUp size={14} color="#888" /> : <ChevronDown size={14} color="#888" />}
            </div>
            {isOpen && (
              <div style={{ padding: "0 16px 16px", borderTop: "1px solid #F3F4F6" }}>
                {phase.upgrades.map((u, j) => (
                  <div key={j} style={{ padding: "12px 0", borderBottom: j < phase.upgrades.length - 1 ? "1px solid #F5F5F5" : "none" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                      <span style={{ fontWeight: 500, fontSize: 13 }}>{u.system}</span>
                      <span style={{ fontSize: 12, color: "#888" }}>{u.cve_id}</span>
                      {u.kev_listed && <KevBadge />}
                      <Badge tier={u.risk_tier} />
                      <span style={{ fontSize: 12, fontWeight: 600, marginLeft: "auto" }}>{u.composite_score}</span>
                    </div>
                    <div style={{ fontSize: 12, color: "#555", marginBottom: 6 }}>{u.action}</div>
                    <div style={{ display: "flex", gap: 16, fontSize: 11, color: "#888" }}>
                      <span>EPSS: {fmt(u.epss_score)}</span>
                      <span>SLA: <SlaBadge status={u.sla_status} /></span>
                      <span>Downtime: {u.estimated_downtime}</span>
                    </div>
                    <div style={{ marginTop: 8, fontSize: 11, color: "#666", background: "#FAFAFA", padding: "8px 10px", borderRadius: 6 }}>
                      <strong>AI justification:</strong> {u.justification}
                    </div>
                    <div style={{ marginTop: 4, fontSize: 11, color: "#888" }}>
                      <strong>Rollback:</strong> {u.rollback_plan}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

// ─── Systems page ────────────────────────────────────────────────────────────
const DEP_GRAPH_POSITIONS = {
  "user-database": { x: 60, y: 20 },
  "internal-wiki": { x: 480, y: 20 },
  "payment-gateway": { x: 60, y: 120 },
  "customer-portal": { x: 300, y: 120 },
  "analytics-dashboard": { x: 60, y: 220 },
  "regulatory-reporting": { x: 300, y: 220 },
};

const SystemsPage = ({ data }) => {
  const [selectedSystem, setSelectedSystem] = useState("payment-gateway");
  const sys = data.systems.find(s => s.name === selectedSystem);
  const sysVulns = data.risk_assessment.filter(v => v.affected_system === selectedSystem);
  const highestTier = sysVulns.reduce((h, v) => {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return order[v.risk_tier] < order[h] ? v.risk_tier : h;
  }, "LOW");

  const deps = data.dependencies;
  const dependents = {};
  deps.forEach(d => { d.depends_on.forEach(dep => { (dependents[dep] = dependents[dep] || []).push(d.system); }); });

  const getSystemTier = (name) => {
    const vulns = data.risk_assessment.filter(v => v.affected_system === name);
    if (!vulns.length) return "LOW";
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return vulns.reduce((h, v) => order[v.risk_tier] < order[h] ? v.risk_tier : h, "LOW");
  };

  const ds = daysSince(sys?.last_patched);

  return (
    <div style={{ padding: "24px 28px", maxWidth: 960, margin: "0 auto" }}>
      <h1 style={{ fontSize: 20, fontWeight: 600, margin: "0 0 20px" }}>Systems</h1>

      <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18, marginBottom: 20 }}>
        <h3 style={{ fontSize: 13, fontWeight: 500, margin: "0 0 12px" }}>Dependency graph</h3>
        <svg width="100%" viewBox="0 0 620 290" style={{ display: "block" }}>
          <defs>
            <marker id="marr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
              <path d="M2 1L8 5L2 9" fill="none" stroke="#999" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </marker>
          </defs>
          {deps.filter(d => d.depends_on.length > 0).map(d => d.depends_on.map(dep => {
            const from = DEP_GRAPH_POSITIONS[d.system];
            const to = DEP_GRAPH_POSITIONS[dep];
            if (!from || !to) return null;
            return <line key={`${d.system}-${dep}`} x1={from.x + 70} y1={from.y + 5} x2={to.x + 70} y2={to.y + 40} stroke="#CCC" strokeWidth={0.8} markerEnd="url(#marr)" />;
          }))}
          {Object.entries(DEP_GRAPH_POSITIONS).map(([name, pos]) => {
            const tier = getSystemTier(name);
            const c = TIER_COLORS[tier];
            const isSelected = name === selectedSystem;
            return (
              <g key={name} onClick={() => setSelectedSystem(name)} style={{ cursor: "pointer" }}>
                <rect x={pos.x} y={pos.y} width={140} height={44} rx={8} fill={c.bg} stroke={isSelected ? c.dot : c.border} strokeWidth={isSelected ? 2 : 0.8} />
                <text x={pos.x + 70} y={pos.y + 26} textAnchor="middle" dominantBaseline="central" fontSize={11} fontWeight={500} fill={c.text} fontFamily="system-ui">{name}</text>
              </g>
            );
          })}
          <g>
            <text x={490} y={110} fontSize={10} fill="#888" fontFamily="system-ui">Click a node to inspect</text>
            {Object.entries(TIER_COLORS).map(([tier, c], i) => (
              <g key={tier}>
                <rect x={490} y={120 + i * 18} width={10} height={10} rx={2} fill={c.bg} stroke={c.border} strokeWidth={0.8} />
                <text x={506} y={129 + i * 18} fontSize={10} fill="#888" fontFamily="system-ui">{tier}</text>
              </g>
            ))}
          </g>
        </svg>
      </div>

      {sys && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
          <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
              <h3 style={{ fontSize: 14, fontWeight: 600, margin: 0 }}>{sys.name}</h3>
              <div style={{ display: "flex", gap: 6 }}>
                <Badge tier={highestTier} />
                <span style={{ fontSize: 10, padding: "2px 8px", borderRadius: 6, background: sys.network_zone === "dmz" || sys.network_zone === "internet_facing" ? "#FEE2E2" : "#F3F4F6", color: sys.network_zone === "dmz" || sys.network_zone === "internet_facing" ? "#991B1B" : "#666" }}>{ZONE_LABELS[sys.network_zone] || sys.network_zone}</span>
              </div>
            </div>
            {[
              ["Criticality", sys.criticality],
              ["Owner", sys.owner],
              ["Users affected", sys.users_affected?.toLocaleString()],
              ["RTO", `${sys.rto_hours}h`],
              ["Data classification", sys.data_classification],
              ["Regulatory", sys.regulatory.join(", ") || "None"],
              ["Last patched", sys.last_patched + (ds ? ` (${ds}d ago)` : "")],
              ["Security incidents", sys.security_incident_count],
              ["Past rollbacks", sys.rollback_count],
              ["Dependents", (dependents[sys.name] || []).join(", ") || "None"],
            ].map(([label, val]) => (
              <div key={label} style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", borderBottom: "1px solid #F5F5F5", fontSize: 12 }}>
                <span style={{ color: "#888" }}>{label}</span>
                <span style={{ fontWeight: 500, textAlign: "right", maxWidth: "55%" }}>{val}</span>
              </div>
            ))}
            {sys.known_issues.length > 0 && (
              <div style={{ marginTop: 12, fontSize: 11, padding: "8px 10px", background: "#FFFBEB", borderRadius: 6, color: "#92400E" }}>
                <strong>Known issues:</strong>
                {sys.known_issues.map((issue, i) => <div key={i} style={{ marginTop: 4 }}>• {issue}</div>)}
              </div>
            )}
          </div>

          <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 18 }}>
            <h3 style={{ fontSize: 13, fontWeight: 500, margin: "0 0 12px" }}>Software components</h3>
            {sys.software.map((sw, i) => {
              const swVulns = sysVulns.filter(v => v.affected_software?.startsWith(sw.name));
              return (
                <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 10px", background: "#FAFAFA", borderRadius: 8, marginBottom: 6 }}>
                  <span style={{ fontWeight: 500, fontSize: 12, minWidth: 110 }}>{sw.name}</span>
                  <span style={{ fontSize: 11, color: "#888" }}>{sw.version}</span>
                  {swVulns.length > 0 && <span style={{ marginLeft: "auto" }}><Badge tier={swVulns.reduce((h, v) => { const o = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }; return o[v.risk_tier] < o[h] ? v.risk_tier : h; }, "LOW")} /></span>}
                </div>
              );
            })}

            <h3 style={{ fontSize: 13, fontWeight: 500, margin: "20px 0 10px" }}>Vulnerabilities ({sysVulns.length})</h3>
            {sysVulns.sort((a, b) => b.composite_score - a.composite_score).map((v, i) => (
              <div key={i} style={{ padding: "8px 10px", borderBottom: i < sysVulns.length - 1 ? "1px solid #F5F5F5" : "none" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                  <span style={{ fontWeight: 500, fontSize: 12 }}>{v.cve_id}</span>
                  {v.kev_listed && <KevBadge />}
                  <Badge tier={v.risk_tier} />
                  <span style={{ marginLeft: "auto", fontWeight: 600, fontSize: 12 }}>{v.composite_score}</span>
                </div>
                <div style={{ fontSize: 11, color: "#888" }}>{v.affected_software} · CVSS {v.cvss_score} · EPSS {fmt(v.epss_score)}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

// ─── Reports page ────────────────────────────────────────────────────────────
const ReportsPage = ({ data }) => {
  const ra = data.risk_assessment;
  const tiers = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  ra.forEach(v => { tiers[v.risk_tier]++; });
  const kevCount = ra.filter(v => v.kev_listed).length;
  const allUpgrades = data.upgrade_plan.phases.flatMap(p => p.upgrades);

  return (
    <div style={{ padding: "24px 28px", maxWidth: 960, margin: "0 auto" }}>
      <h1 style={{ fontSize: 20, fontWeight: 600, margin: "0 0 20px" }}>Reports</h1>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 24 }}>
        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <FileText size={16} color="#3B82F6" />
            <h3 style={{ fontSize: 14, fontWeight: 500, margin: 0 }}>Executive summary</h3>
          </div>
          <p style={{ fontSize: 12, color: "#666", lineHeight: 1.6, margin: "0 0 16px" }}>{data.summary}</p>
          <button style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", borderRadius: 8, border: "1px solid #E5E5E5", background: "#fff", fontSize: 12, cursor: "pointer" }}>
            <Download size={12} /> Export as PDF
          </button>
        </div>
        <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <Activity size={16} color="#8B5CF6" />
            <h3 style={{ fontSize: 14, fontWeight: 500, margin: 0 }}>Upgrade plan</h3>
          </div>
          <p style={{ fontSize: 12, color: "#666", lineHeight: 1.6, margin: "0 0 16px" }}>{allUpgrades.length} upgrades across {data.upgrade_plan.phases.length} phases. {kevCount} CISA KEV items. {tiers.CRITICAL} critical, {tiers.HIGH} high priority.</p>
          <div style={{ display: "flex", gap: 8 }}>
            <button style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", borderRadius: 8, border: "1px solid #E5E5E5", background: "#fff", fontSize: 12, cursor: "pointer" }}>
              <Download size={12} /> Markdown
            </button>
            <button style={{ display: "flex", alignItems: "center", gap: 6, padding: "8px 16px", borderRadius: 8, border: "1px solid #E5E5E5", background: "#fff", fontSize: 12, cursor: "pointer" }}>
              <Download size={12} /> LaTeX
            </button>
          </div>
        </div>
      </div>

      <div style={{ background: "#fff", border: "1px solid #E5E5E5", borderRadius: 12, padding: 20, marginBottom: 20 }}>
        <h3 style={{ fontSize: 14, fontWeight: 500, margin: "0 0 16px" }}>Full risk assessment report</h3>
        {ra.map((v, i) => (
          <div key={i} style={{ padding: "14px 0", borderBottom: i < ra.length - 1 ? "1px solid #F3F4F6" : "none" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <span style={{ fontWeight: 600, fontSize: 13 }}>{v.cve_id}</span>
              {v.kev_listed && <KevBadge />}
              <Badge tier={v.risk_tier} />
              <span style={{ fontSize: 12, color: "#888" }}>{v.affected_system}</span>
              <span style={{ marginLeft: "auto", fontWeight: 600, fontSize: 14 }}>{v.composite_score}</span>
            </div>
            <div style={{ fontSize: 12, color: "#555", marginBottom: 6 }}>{v.affected_software} · CVSS {v.cvss_score} · EPSS {fmt(v.epss_score)}</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 6, marginBottom: 8 }}>
              {Object.entries(v.scores).map(([dim, score]) => (
                <div key={dim} style={{ textAlign: "center" }}>
                  <div style={{ fontSize: 9, color: "#999", marginBottom: 2 }}>{dim.replace(/_/g, " ")}</div>
                  <div style={{ width: "100%", height: 4, background: "#F3F4F6", borderRadius: 2 }}>
                    <div style={{ width: `${score * 10}%`, height: 4, borderRadius: 2, background: score >= 8 ? "#DC2626" : score >= 6 ? "#EA580C" : score >= 4 ? "#D97706" : "#16A34A" }} />
                  </div>
                  <div style={{ fontSize: 10, fontWeight: 500, marginTop: 2 }}>{score}</div>
                </div>
              ))}
            </div>
            <div style={{ fontSize: 11, color: "#666", background: "#FAFAFA", padding: "8px 10px", borderRadius: 6 }}>{v.justification}</div>
          </div>
        ))}
      </div>
    </div>
  );
};

// ─── App ─────────────────────────────────────────────────────────────────────
export default function App() {
  const [page, setPage] = useState("dashboard");
  const data = SAMPLE_DATA;

  return (
    <div style={{ minHeight: "100vh", background: "#FAFAFA", fontFamily: "'DM Sans', system-ui, -apple-system, sans-serif", color: "#111" }}>
      <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet" />
      <Navbar page={page} setPage={setPage} />
      {page === "dashboard" && <DashboardPage data={data} />}
      {page === "calendar" && <CalendarPage data={data} />}
      {page === "systems" && <SystemsPage data={data} />}
      {page === "reports" && <ReportsPage data={data} />}
    </div>
  );
}
