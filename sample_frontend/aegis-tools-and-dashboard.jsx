import { useState } from "react";
import { Shield, LayoutDashboard, Calendar, Server, FileText, Wrench, CheckCircle2, Circle, Play, Terminal, Clock, AlertTriangle, TrendingUp, Package, Code, Database, Cloud, Activity, ChevronRight, Sparkles, ArrowUpRight } from "lucide-react";

// ─── Welcome header component for Dashboard ──────────────────────────
export const WelcomeHeader = ({ userName = "Sai", lastScan = "2 hours ago", criticalCount = 4 }) => {
  const hour = new Date().getHours();
  const greeting = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";

  return (
    <div style={{
      background: "linear-gradient(135deg, #0F172A 0%, #1E293B 100%)",
      borderRadius: 16,
      padding: "24px 28px",
      marginBottom: 24,
      position: "relative",
      overflow: "hidden",
    }}>
      {/* Decorative grid pattern */}
      <svg style={{ position: "absolute", top: 0, right: 0, opacity: 0.08, pointerEvents: "none" }} width="300" height="150" viewBox="0 0 300 150">
        <defs>
          <pattern id="grid" width="20" height="20" patternUnits="userSpaceOnUse">
            <path d="M 20 0 L 0 0 0 20" fill="none" stroke="white" strokeWidth="0.5" />
          </pattern>
        </defs>
        <rect width="300" height="150" fill="url(#grid)" />
      </svg>

      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", position: "relative", zIndex: 1 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
            <Sparkles size={14} color="#60A5FA" />
            <span style={{ fontSize: 11, color: "#60A5FA", fontWeight: 500, letterSpacing: 1, textTransform: "uppercase" }}>
              {greeting}
            </span>
          </div>
          <h1 style={{ fontSize: 24, fontWeight: 600, color: "#fff", margin: "0 0 4px", letterSpacing: -0.3 }}>
            Welcome back, {userName}
          </h1>
          <p style={{ fontSize: 13, color: "#94A3B8", margin: 0 }}>
            Last scan completed {lastScan} · {criticalCount} critical vulnerabilities need attention
          </p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button style={{
            display: "flex", alignItems: "center", gap: 6,
            background: "rgba(255,255,255,0.08)", border: "1px solid rgba(255,255,255,0.15)",
            color: "#fff", padding: "8px 14px", borderRadius: 8, fontSize: 12, cursor: "pointer",
            fontWeight: 500,
          }}>
            <Play size={12} /> Run new scan
          </button>
          <button style={{
            display: "flex", alignItems: "center", gap: 6,
            background: "#3B82F6", border: "1px solid #3B82F6",
            color: "#fff", padding: "8px 14px", borderRadius: 8, fontSize: 12, cursor: "pointer",
            fontWeight: 500,
          }}>
            View plan <ArrowUpRight size={12} />
          </button>
        </div>
      </div>

      {/* Quick stats strip */}
      <div style={{
        display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 16,
        marginTop: 20, paddingTop: 20, borderTop: "1px solid rgba(255,255,255,0.08)",
        position: "relative", zIndex: 1,
      }}>
        {[
          { label: "Scans today", value: "2", trend: "+1", icon: Activity },
          { label: "Active scanners", value: "2", trend: "of 7", icon: Wrench },
          { label: "CVEs tracked", value: "14", trend: "live", icon: Database },
          { label: "Next window", value: "Sat", trend: "02:00", icon: Clock },
        ].map(({ label, value, trend, icon: Icon }, i) => (
          <div key={i} style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div style={{
              width: 32, height: 32, borderRadius: 8,
              background: "rgba(96,165,250,0.1)", display: "flex",
              alignItems: "center", justifyContent: "center",
            }}>
              <Icon size={14} color="#60A5FA" />
            </div>
            <div>
              <div style={{ fontSize: 10, color: "#64748B", marginBottom: 2 }}>{label}</div>
              <div style={{ display: "flex", alignItems: "baseline", gap: 4 }}>
                <span style={{ fontSize: 16, fontWeight: 600, color: "#fff" }}>{value}</span>
                <span style={{ fontSize: 10, color: "#64748B" }}>{trend}</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

// ─── Tool card component ──────────────────────────────────────────────
const ToolCard = ({ tool, onSelect, selected }) => {
  const statusColors = {
    active: { bg: "#ECFDF5", text: "#065F46", dot: "#10B981", label: "Active" },
    planned: { bg: "#F1F5F9", text: "#64748B", dot: "#94A3B8", label: "Planned" },
  };
  const status = statusColors[tool.status];

  return (
    <div
      onClick={() => tool.status === "active" && onSelect(tool.id)}
      style={{
        background: tool.status === "active" ? "#fff" : "#FAFAFA",
        border: selected ? "2px solid #3B82F6" : "1px solid #E5E7EB",
        borderRadius: 12,
        padding: 16,
        cursor: tool.status === "active" ? "pointer" : "default",
        opacity: tool.status === "planned" ? 0.75 : 1,
        transition: "all 0.15s",
        position: "relative",
      }}
    >
      {/* Status dot */}
      <div style={{
        position: "absolute", top: 14, right: 14,
        display: "flex", alignItems: "center", gap: 5,
      }}>
        <div style={{ width: 6, height: 6, borderRadius: "50%", background: status.dot }} />
        <span style={{ fontSize: 9, fontWeight: 500, color: status.text, textTransform: "uppercase", letterSpacing: 0.5 }}>
          {status.label}
        </span>
      </div>

      {/* Logo placeholder + name */}
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
        <div style={{
          width: 36, height: 36, borderRadius: 8,
          background: tool.status === "active" ? tool.color : "#E5E7EB",
          display: "flex", alignItems: "center", justifyContent: "center",
          color: "#fff", fontSize: 14, fontWeight: 600, letterSpacing: -0.5,
        }}>
          {tool.abbr}
        </div>
        <div>
          <div style={{ fontSize: 13, fontWeight: 600, color: "#111" }}>{tool.name}</div>
          <div style={{ fontSize: 10, color: "#6B7280" }}>{tool.category}</div>
        </div>
      </div>

      {/* Description */}
      <p style={{ fontSize: 11, color: "#4B5563", margin: "0 0 10px", lineHeight: 1.5 }}>
        {tool.description}
      </p>

      {/* Stats for active tools */}
      {tool.status === "active" && (
        <div style={{
          display: "flex", gap: 12, paddingTop: 10,
          borderTop: "1px solid #F3F4F6",
        }}>
          <div>
            <div style={{ fontSize: 9, color: "#9CA3AF", textTransform: "uppercase", letterSpacing: 0.5 }}>Findings</div>
            <div style={{ fontSize: 14, fontWeight: 600, color: "#111" }}>{tool.findings}</div>
          </div>
          <div>
            <div style={{ fontSize: 9, color: "#9CA3AF", textTransform: "uppercase", letterSpacing: 0.5 }}>Last run</div>
            <div style={{ fontSize: 11, fontWeight: 500, color: "#111", marginTop: 2 }}>{tool.lastRun}</div>
          </div>
        </div>
      )}
    </div>
  );
};

// ─── Main Tools Page ──────────────────────────────────────────────────
export default function ToolsPage() {
  const [selectedTool, setSelectedTool] = useState("trivy");

  const tools = [
    { id: "trivy", name: "Trivy", abbr: "T", category: "Container & dependency scanning", status: "active", color: "#1904DA", description: "Scans container images, filesystems, and git repos for CVEs and misconfigurations.", findings: 4, lastRun: "2h ago" },
    { id: "semgrep", name: "Semgrep", abbr: "S", category: "Static code analysis", status: "active", color: "#7C3AED", description: "Fast, customizable static analysis with thousands of community-maintained rules.", findings: 6, lastRun: "2h ago" },
    { id: "snyk", name: "Snyk", abbr: "S", category: "Dependency analysis", status: "planned", color: "#4C4A73", description: "Developer-first security for open source dependencies and container images." },
    { id: "nessus", name: "Nessus / Qualys", abbr: "N", category: "Vulnerability management", status: "planned", color: "#00A4E4", description: "Enterprise-grade vulnerability scanning across networks and endpoints." },
    { id: "sonarqube", name: "SonarQube", abbr: "SQ", category: "Code quality & SAST", status: "planned", color: "#4E9BCD", description: "Continuous inspection of code quality and security across 30+ languages." },
    { id: "crowdstrike", name: "CrowdStrike", abbr: "CS", category: "Endpoint telemetry", status: "planned", color: "#FC0000", description: "Endpoint detection and response feeds for real-time threat intelligence." },
    { id: "splunk", name: "Splunk / SIEM", abbr: "SP", category: "Security monitoring", status: "planned", color: "#000000", description: "Aggregates logs and security events from across the infrastructure." },
  ];

  const activeTool = tools.find(t => t.id === selectedTool);

  // Sample scanner output
  const trivyOutput = {
    target: "requirements.txt",
    type: "pip",
    totalFindings: 4,
    breakdown: { critical: 0, high: 0, medium: 3, low: 1 },
    findings: [
      { library: "flask", cve: "CVE-2026-27205", severity: "LOW", installed: "2.2.5", fixed: "3.1.3", title: "Information disclosure via improper caching of session data" },
      { library: "requests", cve: "CVE-2024-35195", severity: "MEDIUM", installed: "2.28.1", fixed: "2.32.0", title: "Session verification bypass when making requests to malicious server" },
      { library: "urllib3", cve: "CVE-2024-37891", severity: "MEDIUM", installed: "1.26.12", fixed: "1.26.19", title: "Proxy-Authorization header not stripped during cross-origin redirects" },
      { library: "jinja2", cve: "CVE-2024-56201", severity: "MEDIUM", installed: "3.1.2", fixed: "3.1.5", title: "Accepting attacker-controlled filename as template causes sandbox escape" },
    ],
  };

  const semgrepOutput = {
    totalFindings: 6,
    breakdown: { error: 2, warning: 3, info: 1 },
    findings: [
      { rule: "python.flask.security.injection.command-injection", severity: "ERROR", file: "app/routes.py:47", message: "User input flows into os.system() without sanitization" },
      { rule: "python.lang.security.audit.dangerous-subprocess", severity: "ERROR", file: "app/utils.py:112", message: "Subprocess with shell=True and user-controlled input" },
      { rule: "python.flask.security.xss.audit", severity: "WARNING", file: "app/views.py:89", message: "Potential XSS via unescaped user input in template" },
    ],
  };

  return (
    <div style={{
      minHeight: "100vh",
      background: "#FAFAFA",
      fontFamily: "'DM Sans', -apple-system, system-ui, sans-serif",
      color: "#111",
    }}>
      <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet" />
      <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />

      {/* Navbar */}
      <nav style={{
        display: "flex", alignItems: "center", gap: 24,
        padding: "14px 28px", borderBottom: "1px solid #E5E5E5",
        background: "#fff", position: "sticky", top: 0, zIndex: 50,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 16, letterSpacing: 2 }}>
          <Shield size={18} /> AEGIS
        </div>
        <div style={{ display: "flex", gap: 4, marginLeft: "auto" }}>
          {[
            { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
            { id: "calendar", label: "Calendar", icon: Calendar },
            { id: "systems", label: "Systems", icon: Server },
            { id: "reports", label: "Reports", icon: FileText },
            { id: "tools", label: "Tools", icon: Wrench, active: true },
          ].map(({ id, label, icon: Icon, active }) => (
            <button key={id} style={{
              display: "flex", alignItems: "center", gap: 6,
              padding: "6px 14px", borderRadius: 8, border: "none",
              background: active ? "#F3F4F6" : "transparent",
              color: active ? "#111" : "#888",
              fontSize: 13, fontWeight: active ? 500 : 400, cursor: "pointer",
            }}>
              <Icon size={14} /> {label}
            </button>
          ))}
        </div>
      </nav>

      <div style={{ padding: "24px 28px", maxWidth: 1100, margin: "0 auto" }}>
        {/* Header */}
        <div style={{ marginBottom: 24 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
            <div>
              <h1 style={{ fontSize: 22, fontWeight: 600, margin: 0, letterSpacing: -0.3 }}>Scanner integrations</h1>
              <p style={{ fontSize: 13, color: "#6B7280", margin: "4px 0 0" }}>
                AEGIS ingests findings from multiple security tools and unifies them into a single risk model.
              </p>
            </div>
            <div style={{
              display: "flex", alignItems: "center", gap: 8,
              background: "#fff", border: "1px solid #E5E7EB",
              borderRadius: 8, padding: "8px 14px",
            }}>
              <div style={{ width: 8, height: 8, borderRadius: "50%", background: "#10B981" }} />
              <span style={{ fontSize: 12, color: "#374151", fontWeight: 500 }}>2 of 7 integrated</span>
            </div>
          </div>
        </div>

        {/* Tool grid */}
        <div style={{ marginBottom: 24 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <h2 style={{ fontSize: 13, fontWeight: 600, margin: 0, color: "#111" }}>All scanners</h2>
            <span style={{
              fontSize: 10, color: "#6B7280", background: "#F3F4F6",
              padding: "2px 8px", borderRadius: 10,
            }}>
              Click an active scanner to view output
            </span>
          </div>
          <div style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(230px, 1fr))",
            gap: 12,
          }}>
            {tools.map(tool => (
              <ToolCard
                key={tool.id}
                tool={tool}
                onSelect={setSelectedTool}
                selected={selectedTool === tool.id && tool.status === "active"}
              />
            ))}
          </div>
        </div>

        {/* CLI commands */}
        <div style={{
          background: "#fff", border: "1px solid #E5E7EB",
          borderRadius: 12, padding: 16, marginBottom: 24,
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <Terminal size={14} color="#6B7280" />
            <h3 style={{ fontSize: 13, fontWeight: 600, margin: 0 }}>Run from CLI</h3>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {[
              { cmd: "aegis pipeline samples/inventory.yaml --trivy --semgrep", desc: "Full pipeline with both active scanners" },
              { cmd: "aegis scan --trivy path/to/repo", desc: "Trivy only — quick container/dependency scan" },
              { cmd: "aegis scan --semgrep path/to/repo", desc: "Semgrep only — static analysis pass" },
            ].map((c, i) => (
              <div key={i} style={{
                display: "flex", alignItems: "center", justifyContent: "space-between",
                padding: "8px 12px", background: "#0F172A", borderRadius: 8,
              }}>
                <code style={{
                  fontFamily: "'JetBrains Mono', monospace",
                  fontSize: 12, color: "#E2E8F0",
                }}>
                  $ {c.cmd}
                </code>
                <span style={{ fontSize: 10, color: "#64748B", marginLeft: 16 }}>{c.desc}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Scanner output — dynamic based on selection */}
        {activeTool && activeTool.status === "active" && (
          <div style={{
            background: "#fff", border: "1px solid #E5E7EB",
            borderRadius: 12, padding: 20,
          }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div style={{
                  width: 32, height: 32, borderRadius: 8,
                  background: activeTool.color,
                  display: "flex", alignItems: "center", justifyContent: "center",
                  color: "#fff", fontSize: 13, fontWeight: 600,
                }}>
                  {activeTool.abbr}
                </div>
                <div>
                  <h3 style={{ fontSize: 14, fontWeight: 600, margin: 0 }}>{activeTool.name} output</h3>
                  <div style={{ fontSize: 11, color: "#6B7280", marginTop: 2 }}>
                    Last run {activeTool.lastRun} · {activeTool.findings} findings
                  </div>
                </div>
              </div>
              <button style={{
                display: "flex", alignItems: "center", gap: 4,
                fontSize: 11, color: "#3B82F6", background: "none",
                border: "none", cursor: "pointer", fontWeight: 500,
              }}>
                View raw JSON <ChevronRight size={12} />
              </button>
            </div>

            {selectedTool === "trivy" && (
              <div>
                {/* Summary strip */}
                <div style={{
                  display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8,
                  marginBottom: 16,
                }}>
                  {[
                    { label: "Critical", value: trivyOutput.breakdown.critical, color: "#DC2626" },
                    { label: "High", value: trivyOutput.breakdown.high, color: "#EA580C" },
                    { label: "Medium", value: trivyOutput.breakdown.medium, color: "#D97706" },
                    { label: "Low", value: trivyOutput.breakdown.low, color: "#16A34A" },
                  ].map((s, i) => (
                    <div key={i} style={{
                      background: "#F9FAFB", borderRadius: 8, padding: "10px 12px",
                      borderLeft: `3px solid ${s.color}`,
                    }}>
                      <div style={{ fontSize: 10, color: "#6B7280", textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 2 }}>
                        {s.label}
                      </div>
                      <div style={{ fontSize: 18, fontWeight: 600, color: s.color }}>{s.value}</div>
                    </div>
                  ))}
                </div>

                {/* Target info */}
                <div style={{
                  display: "flex", gap: 16, padding: "10px 12px",
                  background: "#F9FAFB", borderRadius: 8, marginBottom: 12,
                  fontSize: 12,
                }}>
                  <span><span style={{ color: "#6B7280" }}>Target: </span><code style={{ fontFamily: "'JetBrains Mono', monospace", color: "#111" }}>{trivyOutput.target}</code></span>
                  <span><span style={{ color: "#6B7280" }}>Type: </span><code style={{ fontFamily: "'JetBrains Mono', monospace", color: "#111" }}>{trivyOutput.type}</code></span>
                </div>

                {/* Findings table */}
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid #E5E7EB" }}>
                      {["Library", "CVE", "Severity", "Installed", "Fixed in", "Description"].map(h => (
                        <th key={h} style={{ textAlign: "left", padding: "8px 10px", fontSize: 10, color: "#6B7280", fontWeight: 500, textTransform: "uppercase", letterSpacing: 0.5 }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {trivyOutput.findings.map((f, i) => (
                      <tr key={i} style={{ borderBottom: "1px solid #F3F4F6" }}>
                        <td style={{ padding: "10px", fontFamily: "'JetBrains Mono', monospace", fontWeight: 500 }}>{f.library}</td>
                        <td style={{ padding: "10px", color: "#3B82F6", fontFamily: "'JetBrains Mono', monospace", fontSize: 11 }}>{f.cve}</td>
                        <td style={{ padding: "10px" }}>
                          <span style={{
                            fontSize: 10, fontWeight: 600, padding: "2px 8px", borderRadius: 4,
                            background: f.severity === "LOW" ? "#ECFDF5" : f.severity === "MEDIUM" ? "#FFFBEB" : "#FEE2E2",
                            color: f.severity === "LOW" ? "#065F46" : f.severity === "MEDIUM" ? "#92400E" : "#991B1B",
                          }}>{f.severity}</span>
                        </td>
                        <td style={{ padding: "10px", color: "#6B7280", fontFamily: "'JetBrains Mono', monospace", fontSize: 11 }}>{f.installed}</td>
                        <td style={{ padding: "10px", color: "#059669", fontFamily: "'JetBrains Mono', monospace", fontSize: 11, fontWeight: 500 }}>{f.fixed}</td>
                        <td style={{ padding: "10px", color: "#4B5563", maxWidth: 300 }}>{f.title}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {selectedTool === "semgrep" && (
              <div>
                <div style={{
                  display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8,
                  marginBottom: 16,
                }}>
                  {[
                    { label: "Error", value: semgrepOutput.breakdown.error, color: "#DC2626" },
                    { label: "Warning", value: semgrepOutput.breakdown.warning, color: "#D97706" },
                    { label: "Info", value: semgrepOutput.breakdown.info, color: "#3B82F6" },
                  ].map((s, i) => (
                    <div key={i} style={{
                      background: "#F9FAFB", borderRadius: 8, padding: "10px 12px",
                      borderLeft: `3px solid ${s.color}`,
                    }}>
                      <div style={{ fontSize: 10, color: "#6B7280", textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 2 }}>{s.label}</div>
                      <div style={{ fontSize: 18, fontWeight: 600, color: s.color }}>{s.value}</div>
                    </div>
                  ))}
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {semgrepOutput.findings.map((f, i) => (
                    <div key={i} style={{
                      background: "#F9FAFB", borderRadius: 8, padding: 12,
                      borderLeft: `3px solid ${f.severity === "ERROR" ? "#DC2626" : f.severity === "WARNING" ? "#D97706" : "#3B82F6"}`,
                    }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
                        <code style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 11, color: "#111", fontWeight: 500 }}>
                          {f.rule}
                        </code>
                        <span style={{
                          fontSize: 9, fontWeight: 600, padding: "2px 8px", borderRadius: 4,
                          background: f.severity === "ERROR" ? "#FEE2E2" : f.severity === "WARNING" ? "#FFFBEB" : "#EFF6FF",
                          color: f.severity === "ERROR" ? "#991B1B" : f.severity === "WARNING" ? "#92400E" : "#1E40AF",
                        }}>{f.severity}</span>
                      </div>
                      <div style={{ fontSize: 12, color: "#4B5563", marginBottom: 4 }}>{f.message}</div>
                      <code style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 10, color: "#6B7280" }}>{f.file}</code>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
