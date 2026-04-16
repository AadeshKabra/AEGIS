import { useEffect, useState } from "react";
import "./App.css";
import AegisDashboard from "./AegisDashboard.jsx";

type ScanResponse = {
  session_id: string;
  generated_at: string;
  inventory: unknown;
  systems: unknown[];
  dependencies: unknown[];
  dependency_map?: unknown;
  vulnerabilities: unknown[];
  risk_assessment: unknown[];
  upgrade_plan: unknown;
  tool_results?: unknown;
};

const API_BASE = window.location.origin;

export default function App() {
  const [data, setData] = useState<ScanResponse | null>(null);
  const [error, setError] = useState<string>("");

  const normalize = (j: unknown): ScanResponse => {
    const obj = (j && typeof j === "object" ? (j as Record<string, unknown>) : {}) as Record<
      string,
      unknown
    >;
    const inventory = (obj.inventory && typeof obj.inventory === "object" ? obj.inventory : {}) as Record<
      string,
      unknown
    >;

    const systems = Array.isArray(obj.systems)
      ? (obj.systems as unknown[])
      : Array.isArray(inventory.systems)
      ? (inventory.systems as unknown[])
      : [];

    const depMapRaw = obj.dependency_map || obj.dependencyMap;
    const depMap =
      depMapRaw && typeof depMapRaw === "object" ? (depMapRaw as Record<string, unknown>) : undefined;
    const dependencies = Array.isArray(obj.dependencies)
      ? (obj.dependencies as unknown[])
      : Array.isArray(depMap?.dependencies)
      ? (depMap?.dependencies as unknown[])
      : [];
    return {
      ...(obj as unknown as ScanResponse),
      inventory,
      systems,
      dependencies,
    } as ScanResponse;
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const params = new URLSearchParams(window.location.search);
        const sessionId = params.get("session_id");

        const r = sessionId
          ? await fetch(`${API_BASE}/api/session/${encodeURIComponent(sessionId)}`)
          : await fetch(`${API_BASE}/api/scan`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ inventory_path: "samples/inventory.yaml" }),
            });
        if (!r.ok) throw new Error(await r.text());
        const j = await r.json();
        if (!cancelled) setData(normalize(j));
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return (
      <div style={{ fontFamily: "system-ui", padding: 24 }}>
        <h2>AEGIS dashboard failed to load</h2>
        <pre style={{ whiteSpace: "pre-wrap" }}>{error}</pre>
        <p>
          Make sure the API is running at <code>{API_BASE}</code>.
        </p>
      </div>
    );
  }

  if (!data) {
    return (
      <div style={{ fontFamily: "system-ui", padding: 24 }}>
        Loading AEGIS scan…
      </div>
    );
  }

  return (
    <AegisDashboard
      data={data}
      onUpdate={(patch: Partial<ScanResponse>) =>
        setData((prev) => (prev ? normalize({ ...prev, ...patch }) : prev))
      }
    />
  );
}
