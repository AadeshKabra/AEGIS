from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aegis.agents import ingester, risk_assessor, upgrade_planner
from aegis.orchestrator import _extract_path as extract_path
from aegis.web.session_store import SessionStore
from aegis.web.reports.latex_templates import (
    tool_findings_summary_to_latex,
    tool_outputs_to_latex,
    vulnerabilities_to_latex,
)
from aegis.web.reports.pdf import PdfBuildError, compile_tex_to_pdf


class ScanRequest(BaseModel):
    inventory_path: str | None = Field(default=None, description="Path to an inventory YAML file")
    inventory_yaml: str | None = Field(default=None, description="Inline YAML contents (demo)")


class ReplanRequest(BaseModel):
    constraints: dict[str, Any] = Field(default_factory=dict, description="Constraint overrides/updates")
    message: str | None = Field(default=None, description="Natural-language constraint message (demo)")

def _message_to_constraint_patch(message: str) -> dict[str, Any]:
    """
    Deterministic, demo-friendly parser for common replanning constraints.
    Returns a dict suitable to merge into the inner constraints map.
    """
    import re
    from datetime import date, timedelta

    m = (message or "").strip().lower()
    patch: dict[str, Any] = {}

    # Extract explicit dates YYYY-MM-DD
    dates = re.findall(r"\b(20\d{2}-\d{2}-\d{2})\b", m)
    if dates:
        patch["blackout_dates"] = sorted(set(dates))

    if "today" in m:
        patch.setdefault("blackout_dates", [])
        patch["blackout_dates"].append(date.today().isoformat())
    if "tomorrow" in m:
        patch.setdefault("blackout_dates", [])
        patch["blackout_dates"].append((date.today() + timedelta(days=1)).isoformat())

    # Simple resource throttling
    if "one at a time" in m or "only one at a time" in m:
        patch.setdefault("it_resources", {})
        patch["it_resources"]["max_parallel_upgrades"] = 1

    return patch


def create_app(*, allow_dev_cors: bool = True) -> FastAPI:
    app = FastAPI(title="AEGIS API", version="0.2.0")

    if allow_dev_cors:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    store = SessionStore()
    app.state.session_store = store

    def _new_session_template() -> dict[str, Any]:
        return {
            "inventory": {},
            "dependency_map": {},
            "constraints": {},
            "architecture": {},
            "change_history": {},
            "vulnerabilities": [],
            "risk_assessment": [],
            "upgrade_plan": {},
            "history": [],
        }

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/api/scan")
    def scan(req: ScanRequest):
        """
        Run ingest → assess → plan and return a session snapshot.

        This is the primary endpoint the demo UI calls.
        """
        if not req.inventory_path and not req.inventory_yaml:
            raise HTTPException(
                status_code=400,
                detail="Provide inventory_path or inventory_yaml",
            )

        session = _new_session_template()
        stored = store.create(session)

        inventory_path = req.inventory_path
        if req.inventory_yaml:
            run_dir = Path(".aegis_runs") / stored.session_id
            run_dir.mkdir(parents=True, exist_ok=True)
            inventory_path = str((run_dir / "inventory.yaml").resolve())
            Path(inventory_path).write_text(req.inventory_yaml, encoding="utf-8")

        resolved = extract_path(inventory_path or "")
        if not resolved:
            raise HTTPException(status_code=404, detail=f"Inventory file not found: {inventory_path}")

        try:
            vulns = ingester.run(resolved, session)
            assessment = risk_assessor.run(session)
            plan = upgrade_planner.run(session)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Pipeline failed: {exc}") from exc

        # Store full session for UI + reports + replan
        store.update(stored.session_id, session)

        inventory = session.get("inventory", {}) or {}
        dep_map = session.get("dependency_map", {}) or {}

        return {
            "session_id": stored.session_id,
            "generated_at": stored.updated_at,
            "inventory": inventory,
            "systems": inventory.get("systems", []),
            "dependencies": dep_map.get("dependencies", []),
            "vulnerabilities": vulns,
            "risk_assessment": assessment,
            "upgrade_plan": plan,
        }

    @app.post("/api/replan/{session_id}")
    def replan(session_id: str, req: ReplanRequest):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        session = dict(stored.data)
        current = session.get("constraints") if isinstance(session.get("constraints"), dict) else {}

        # Build a patch from either explicit constraints JSON or a natural-language message.
        patch = dict(req.constraints or {})
        if req.message:
            patch.update(_message_to_constraint_patch(req.message))

        # Constraints file shape in this repo is often { "constraints": { ... } }.
        if "constraints" in patch and isinstance(patch.get("constraints"), dict):
            merged = {**current, **patch}
        else:
            inner = current.get("constraints") if isinstance(current.get("constraints"), dict) else {}
            merged_inner = {**inner, **patch}
            merged = dict(current)
            merged["constraints"] = merged_inner

        session["constraints"] = merged
        try:
            plan = upgrade_planner.run(session)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Replan failed: {exc}") from exc
        store.update(session_id, session)
        return {"session_id": session_id, "upgrade_plan": plan, "constraints": merged}

    @app.get("/api/session/{session_id}")
    def get_session(session_id: str):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        return {
            "session_id": stored.session_id,
            "created_at": stored.created_at,
            "updated_at": stored.updated_at,
            **stored.data,
        }

    # Serve built frontend (optional; used by CLI demo command).
    repo_root = Path(__file__).resolve().parents[2]
    dist_dir = repo_root / "frontend" / "dist"
    assets_dir = dist_dir / "assets"
    if dist_dir.is_dir() and (dist_dir / "index.html").is_file():
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/")
        def ui_index():
            return FileResponse(str(dist_dir / "index.html"))

    @app.get("/api/reports/{session_id}/upgrade-plan.tex", response_class=PlainTextResponse)
    def report_upgrade_plan_tex(session_id: str):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        plan = stored.data.get("upgrade_plan") or {}
        # Reuse existing LaTeX generator
        tex = upgrade_planner._plan_to_latex(plan)  # type: ignore[attr-defined]

        tool_section = (tool_findings_summary_to_latex(session=stored.data) or "") + (
            tool_outputs_to_latex(session=stored.data) or ""
        )
        if tool_section.strip():
            needle = r"\end{document}"
            if needle in tex:
                tex = tex.rsplit(needle, 1)[0] + "\n" + tool_section + "\n" + needle + "\n"
            else:
                tex = tex + "\n" + tool_section
        return tex

    @app.get("/api/reports/{session_id}/vulnerabilities.tex", response_class=PlainTextResponse)
    def report_vulnerabilities_tex(session_id: str):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        tex = vulnerabilities_to_latex(session=stored.data)

        # Defensive: ensure tool sections are present whenever tool_results exist.
        # This prevents "tool_results saved but missing from PDF" scenarios caused by
        # stale/cached report generation logic in a running server process.
        tool_section = (tool_findings_summary_to_latex(session=stored.data) or "") + (
            tool_outputs_to_latex(session=stored.data) or ""
        )
        if tool_section.strip() and ("Tool Findings Summary" not in tex) and ("Tool Outputs" not in tex):
            needle = r"\end{document}"
            if needle in tex:
                tex = tex.rsplit(needle, 1)[0] + "\n" + tool_section + "\n" + needle + "\n"
            else:
                tex = tex + "\n" + tool_section
        return tex

    def _report_dir(session_id: str) -> Path:
        d = Path(".aegis_runs") / session_id / "reports"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @app.get("/api/reports/{session_id}/upgrade-plan.pdf")
    def report_upgrade_plan_pdf(session_id: str, download: bool = False):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        out_dir = _report_dir(session_id)
        tex_path = out_dir / "upgrade-plan.tex"
        pdf_path = out_dir / "upgrade-plan.pdf"
        tex = report_upgrade_plan_tex(session_id)
        tex_path.write_text(tex, encoding="utf-8")
        if (not pdf_path.is_file()) or (pdf_path.stat().st_mtime < tex_path.stat().st_mtime):
            try:
                compile_tex_to_pdf(tex_path=tex_path, out_dir=out_dir)
            except PdfBuildError as exc:
                raise HTTPException(status_code=500, detail=str(exc)) from exc
        if download:
            return FileResponse(
                path=str(pdf_path),
                media_type="application/pdf",
                filename="upgrade-plan.pdf",
                content_disposition_type="attachment",
            )
        return Response(
            content=pdf_path.read_bytes(),
            media_type="application/pdf",
            headers={"Content-Disposition": "inline"},
        )

    @app.get("/api/reports/{session_id}/vulnerabilities.pdf")
    def report_vulnerabilities_pdf(session_id: str, download: bool = False):
        stored = store.get(session_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Unknown session_id")
        out_dir = _report_dir(session_id)
        tex_path = out_dir / "vulnerabilities.tex"
        pdf_path = out_dir / "vulnerabilities.pdf"
        tex = report_vulnerabilities_tex(session_id)
        tex_path.write_text(tex, encoding="utf-8")
        if (not pdf_path.is_file()) or (pdf_path.stat().st_mtime < tex_path.stat().st_mtime):
            try:
                compile_tex_to_pdf(tex_path=tex_path, out_dir=out_dir)
            except PdfBuildError as exc:
                raise HTTPException(status_code=500, detail=str(exc)) from exc
        if download:
            return FileResponse(
                path=str(pdf_path),
                media_type="application/pdf",
                filename="vulnerabilities.pdf",
                content_disposition_type="attachment",
            )
        return Response(
            content=pdf_path.read_bytes(),
            media_type="application/pdf",
            headers={"Content-Disposition": "inline"},
        )

    return app


app = create_app()

