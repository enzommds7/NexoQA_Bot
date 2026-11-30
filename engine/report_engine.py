"""Motor de relatórios HTML (dark mode azul/preto/branco), JSON e histórico com timestamp."""

from __future__ import annotations

from datetime import datetime
import html
import json
import os
from pathlib import Path
from typing import Any
import webbrowser

from engine.models import (
    AuditReport,
    CLASS_APROVADA,
    CLASS_CONFIRMADA,
    CLASS_FALSO_POSITIVO,
    CLASS_NAO_EXECUTADA,
    CLASS_SUSPEITA,
    CLASSIFICATION_LABELS,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LABELS,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_ORDER,
)
from engine.sanitizer import sanitize_dict, sanitize_text


def create_run_dir(reports_dir: Path) -> tuple[str, Path]:
    """Cria pasta exclusiva `run_YYYYMMDD_HHMMSS` sem sobrescrever execuções anteriores."""
    reports_dir = Path(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    base_stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_id = f"run_{base_stamp}"
    run_dir = reports_dir / run_id
    counter = 2
    while run_dir.exists():
        run_id = f"run_{base_stamp}_{counter:02d}"
        run_dir = reports_dir / run_id
        counter += 1
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "evidence").mkdir(parents=True, exist_ok=True)
    return run_id, run_dir


def build_recommendations(report: AuditReport) -> list[dict[str, Any]]:
    """Consolida recomendações técnicas priorizadas por severidade e confiabilidade."""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    for finding in report.all_findings():
        if finding.classification in {CLASS_APROVADA, CLASS_FALSO_POSITIVO}:
            continue
        rec = sanitize_text(finding.recommendation or "").strip()
        if not rec:
            continue
        key = f"{finding.severity}:{rec.lower()}"
        if key in seen:
            continue
        seen.add(key)
        items.append(
            {
                "priority": finding.severity,
                "priority_label": SEVERITY_LABELS.get(finding.severity, finding.severity),
                "classification": finding.classification,
                "classification_label": CLASSIFICATION_LABELS.get(
                    finding.classification, finding.classification
                ),
                "module": finding.module,
                "finding_id": finding.finding_id,
                "title": sanitize_text(finding.title),
                "recommendation": rec,
                "location": sanitize_text(finding.location),
            }
        )

    for test_res in report.ui_results:
        if test_res.status == "FAIL":
            rec = f"Corrigir regressão funcional no cenário {test_res.test_id} ({test_res.name})."
            items.append(
                {
                    "priority": SEVERITY_HIGH,
                    "priority_label": SEVERITY_LABELS[SEVERITY_HIGH],
                    "classification": CLASS_CONFIRMADA,
                    "classification_label": CLASSIFICATION_LABELS[CLASS_CONFIRMADA],
                    "module": "ui",
                    "finding_id": test_res.test_id,
                    "title": f"Falha no teste UI {test_res.test_id}",
                    "recommendation": rec,
                    "location": test_res.evidence,
                }
            )
        elif test_res.status == "INCONCLUSIVO":
            rec = f"Revisar estabilidade de seletores/estado inicial para {test_res.test_id}."
            items.append(
                {
                    "priority": SEVERITY_LOW,
                    "priority_label": SEVERITY_LABELS[SEVERITY_LOW],
                    "classification": CLASS_SUSPEITA,
                    "classification_label": CLASSIFICATION_LABELS[CLASS_SUSPEITA],
                    "module": "ui",
                    "finding_id": test_res.test_id,
                    "title": f"Teste UI inconclusivo: {test_res.test_id}",
                    "recommendation": rec,
                    "location": test_res.evidence,
                }
            )

    items.sort(key=lambda item: SEVERITY_ORDER.get(item["priority"], 99))
    return items


def _rel_href(target_path: str, base_dir: Path) -> str:
    if not target_path:
        return ""
    try:
        rel = os.path.relpath(Path(target_path).resolve(), base_dir.resolve())
        return rel.replace("\\", "/")
    except Exception:
        return target_path.replace("\\", "/")


def _esc(value: Any) -> str:
    return html.escape(sanitize_text(str(value or "")), quote=True)


def _badge_for_status(status: str) -> str:
    s = (status or "").upper()
    if s in {"PASS", "OK", "APROVADA"}:
        cls = "badge-pass"
    elif s in {"FAIL", "FALHA", "CRITICAL", "HIGH"}:
        cls = "badge-fail"
    elif s in {"INCONCLUSIVO", "ATENCAO", "SUSPEITA", "MEDIUM"}:
        cls = "badge-warn"
    elif s in {"FALSO_POSITIVO"}:
        cls = "badge-fp"
    else:
        cls = "badge-info"
    return f'<span class="badge {cls}">{_esc(status)}</span>'


def _badge_for_severity(sev: str) -> str:
    s = (sev or "INFO").upper()
    cls_map = {
        SEVERITY_CRITICAL: "sev-critical",
        SEVERITY_HIGH: "sev-high",
        SEVERITY_MEDIUM: "sev-medium",
        SEVERITY_LOW: "sev-low",
        SEVERITY_INFO: "sev-info",
    }
    label = SEVERITY_LABELS.get(s, s)
    return f'<span class="badge {cls_map.get(s, "sev-info")}">{_esc(label)}</span>'


def _badge_for_class(classification: str) -> str:
    c = (classification or "").upper()
    cls_map = {
        CLASS_CONFIRMADA: "cls-confirmed",
        CLASS_SUSPEITA: "cls-suspected",
        CLASS_FALSO_POSITIVO: "cls-fp",
        CLASS_NAO_EXECUTADA: "cls-notexec",
        CLASS_APROVADA: "cls-ok",
    }
    label = CLASSIFICATION_LABELS.get(c, c)
    return f'<span class="badge {cls_map.get(c, "cls-notexec")}">{_esc(label)}</span>'


class ReportEngine:
    """Gera exportação JSON, histórico incremental e relatório HTML em dark mode."""

    def __init__(self, reports_dir: Path):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.history_path = self.reports_dir / "history.json"

    def load_history(self) -> list[dict[str, Any]]:
        """Carrega histórico de execuções anteriores preservando registros existentes."""
        if not self.history_path.is_file():
            return []
        try:
            data = json.loads(self.history_path.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def generate(self, report: AuditReport, run_dir: Path) -> tuple[Path, Path]:
        """Salva JSON, atualiza histórico e gera o relatório HTML profissional."""
        run_dir = Path(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)

        if not report.recommendations:
            report.recommendations = build_recommendations(report)

        json_path = run_dir / "report.json"
        html_path = run_dir / "report.html"
        report.report_dir = str(run_dir)
        report.json_path = str(json_path)
        report.html_path = str(html_path)

        payload = sanitize_dict(report.to_dict())
        json_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        history = self._append_history(report, run_dir, json_path, html_path)
        html_content = self._render_html(report, run_dir, history)
        html_path.write_text(html_content, encoding="utf-8")

        return html_path, json_path

    def _append_history(
        self,
        report: AuditReport,
        run_dir: Path,
        json_path: Path,
        html_path: Path,
    ) -> list[dict[str, Any]]:
        history = self.load_history()
        ui = report.ui_summary()
        sev = report.severity_counts()
        entry = {
            "run_id": report.run_id,
            "mode": report.mode,
            "started_at": report.started_at,
            "finished_at": report.finished_at,
            "duration": round(report.duration, 2),
            "ui_total": ui["total"],
            "ui_passed": ui["passed"],
            "ui_failed": ui["failed"],
            "ui_inconclusive": ui["inconclusive"],
            "ui_pass_rate": ui["pass_rate"],
            "critical_high": sev.get(SEVERITY_CRITICAL, 0) + sev.get(SEVERITY_HIGH, 0),
            "html_rel": _rel_href(str(html_path), run_dir),
            "html_from_reports": _rel_href(str(html_path), self.reports_dir),
            "json_from_reports": _rel_href(str(json_path), self.reports_dir),
            "html_abs": str(html_path),
        }
        # Evita duplicar se chamado duas vezes para o mesmo run_id
        history = [item for item in history if item.get("run_id") != report.run_id]
        history.append(entry)
        self.history_path.write_text(
            json.dumps(sanitize_dict(history), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return history

    def _render_html(
        self,
        report: AuditReport,
        run_dir: Path,
        history: list[dict[str, Any]],
    ) -> str:
        ui = report.ui_summary()
        sev = report.severity_counts()
        cls_counts = report.classification_counts()
        all_findings = report.all_findings()
        modules_by_name = {m.module: m for m in report.modules}

        ui_rows = self._render_ui_rows(report, run_dir)
        findings_rows = self._render_finding_rows(all_findings)
        module_cards = self._render_module_cards(report)
        perf_section = self._render_performance_section(modules_by_name.get("performance"))
        static_section = self._render_static_section(modules_by_name.get("static"))
        logcat_section = self._render_logcat_section(modules_by_name.get("logcat"), run_dir)
        security_section = self._render_security_section(modules_by_name.get("security"))
        rec_rows = self._render_recommendation_rows(report.recommendations)
        history_rows = self._render_history_rows(history, run_dir, report.run_id)

        dev = report.device_info or {}
        env_badge = (
            "Emulador / Debug"
            if (dev.get("is_emulator") or dev.get("is_debuggable"))
            else "Dispositivo / Release"
        )

        return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nexo QA Bot v1.0 — Relatório {_esc(report.run_id)}</title>
<style>
  :root {{
    --bg-black: #04070d;
    --bg-panel: #0a101d;
    --bg-card: #0f172a;
    --bg-elevated: #162238;
    --border: #1e3a5f;
    --border-soft: #1e293b;
    --blue-primary: #2563eb;
    --blue-bright: #3b82f6;
    --blue-ice: #60a5fa;
    --white: #ffffff;
    --text-main: #f1f5f9;
    --text-muted: #94a3b8;
    --pass: #22c55e;
    --fail: #ef4444;
    --warn: #f59e0b;
    --critical: #dc2626;
    --fp: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: radial-gradient(circle at top right, #0d1f3d 0%, var(--bg-black) 55%);
    color: var(--text-main);
    line-height: 1.55;
  }}
  a {{ color: var(--blue-ice); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .container {{
    max-width: 1360px;
    margin: 0 auto;
    padding: 28px 24px 64px;
  }}
  .hero {{
    background: linear-gradient(135deg, #070d19 0%, #0f1f3d 65%, #172e5c 100%);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 26px 30px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    box-shadow: 0 18px 45px rgba(0, 0, 0, 0.55);
  }}
  .brand-tag {{
    display: inline-block;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--blue-ice);
    background: rgba(37, 99, 235, 0.16);
    border: 1px solid rgba(59, 130, 246, 0.4);
    padding: 4px 10px;
    border-radius: 999px;
    margin-bottom: 10px;
  }}
  .hero h1 {{
    margin: 0 0 6px;
    font-size: 28px;
    color: var(--white);
    font-weight: 700;
  }}
  .hero-meta {{
    color: var(--text-muted);
    font-size: 13px;
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
  }}
  .hero-actions {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
  }}
  .btn {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 9px 15px;
    border-radius: 10px;
    font-size: 13px;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--bg-card);
    color: var(--white);
    cursor: pointer;
  }}
  .btn-primary {{
    background: var(--blue-primary);
    border-color: var(--blue-bright);
  }}
  .btn:hover {{ filter: brightness(1.12); text-decoration: none; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 14px;
    margin-top: 22px;
  }}
  .kpi {{
    background: var(--bg-panel);
    border: 1px solid var(--border-soft);
    border-top: 3px solid var(--blue-primary);
    border-radius: 12px;
    padding: 16px 18px;
  }}
  .kpi-label {{
    font-size: 12px;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }}
  .kpi-value {{
    font-size: 28px;
    font-weight: 700;
    color: var(--white);
    margin-top: 4px;
  }}
  .kpi-sub {{
    font-size: 12px;
    color: var(--text-muted);
    margin-top: 3px;
  }}
  .section {{
    margin-top: 28px;
    background: var(--bg-panel);
    border: 1px solid var(--border-soft);
    border-radius: 14px;
    padding: 22px 24px;
  }}
  .section h2 {{
    margin: 0 0 14px;
    font-size: 19px;
    color: var(--white);
    border-bottom: 1px solid var(--border-soft);
    padding-bottom: 10px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
  }}
  .module-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
  }}
  .module-card {{
    background: var(--bg-card);
    border: 1px solid var(--border-soft);
    border-radius: 12px;
    padding: 16px;
  }}
  .module-card-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
  }}
  .module-card h3 {{
    margin: 0;
    font-size: 15px;
    color: var(--white);
  }}
  .module-card p {{
    margin: 0;
    font-size: 13px;
    color: var(--text-muted);
  }}
  .badge {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.03em;
    border: 1px solid transparent;
    white-space: nowrap;
  }}
  .badge-pass, .cls-ok {{ background: rgba(34,197,94,0.16); color: #86efac; border-color: rgba(34,197,94,0.35); }}
  .badge-fail, .sev-critical, .sev-high, .cls-confirmed {{ background: rgba(239,68,68,0.18); color: #fca5a5; border-color: rgba(239,68,68,0.4); }}
  .badge-warn, .sev-medium, .cls-suspected {{ background: rgba(245,158,11,0.16); color: #fcd34d; border-color: rgba(245,158,11,0.38); }}
  .sev-low {{ background: rgba(59,130,246,0.16); color: #93c5fd; border-color: rgba(59,130,246,0.38); }}
  .badge-info, .sev-info, .cls-notexec {{ background: rgba(148,163,184,0.15); color: #cbd5e1; border-color: rgba(148,163,184,0.3); }}
  .badge-fp, .cls-fp {{ background: rgba(56,189,248,0.15); color: #7dd3fc; border-color: rgba(56,189,248,0.35); }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }}
  th, td {{
    text-align: left;
    padding: 11px 10px;
    border-bottom: 1px solid var(--border-soft);
    vertical-align: top;
  }}
  th {{
    color: var(--blue-ice);
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    background: rgba(15, 23, 42, 0.7);
  }}
  tr:hover td {{ background: rgba(37, 99, 235, 0.06); }}
  .thumb {{
    width: 68px;
    height: 110px;
    object-fit: cover;
    border-radius: 6px;
    border: 1px solid var(--border);
    cursor: pointer;
    transition: transform 0.15s ease;
    background: var(--bg-black);
  }}
  .thumb:hover {{ transform: scale(1.06); border-color: var(--blue-bright); }}
  .callout {{
    background: rgba(37, 99, 235, 0.11);
    border: 1px solid rgba(59, 130, 246, 0.35);
    border-left: 4px solid var(--blue-bright);
    border-radius: 10px;
    padding: 12px 15px;
    font-size: 13px;
    color: #dbeafe;
    margin-bottom: 14px;
  }}
  .pill-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 14px;
  }}
  .filter-btn {{
    background: var(--bg-card);
    color: var(--text-main);
    border: 1px solid var(--border-soft);
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }}
  .filter-btn.active {{
    background: var(--blue-primary);
    border-color: var(--blue-bright);
    color: var(--white);
  }}
  .progress-wrap {{
    background: var(--bg-black);
    border: 1px solid var(--border-soft);
    border-radius: 999px;
    height: 12px;
    overflow: hidden;
    margin-top: 6px;
  }}
  .progress-fill {{
    background: linear-gradient(90deg, var(--blue-primary), var(--blue-ice));
    height: 100%;
  }}
  code, pre {{
    font-family: 'Cascadia Code', 'Consolas', monospace;
    background: var(--bg-black);
    color: #bfdbfe;
    border-radius: 6px;
  }}
  code {{ padding: 2px 6px; font-size: 12px; }}
  pre {{
    padding: 10px 12px;
    font-size: 12px;
    overflow-x: auto;
    border: 1px solid var(--border-soft);
    margin: 6px 0 0;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .stat-row {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 14px;
  }}
  .stat-box {{
    background: var(--bg-card);
    border: 1px solid var(--border-soft);
    border-radius: 10px;
    padding: 12px;
  }}
  .stat-box span {{ display: block; font-size: 11px; color: var(--text-muted); text-transform: uppercase; }}
  .stat-box strong {{ font-size: 20px; color: var(--white); }}
  .modal {{
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 15, 0.92);
    z-index: 9999;
    align-items: center;
    justify-content: center;
    flex-direction: column;
    padding: 24px;
  }}
  .modal.open {{ display: flex; }}
  .modal img {{
    max-width: 90vw;
    max-height: 82vh;
    border-radius: 10px;
    border: 2px solid var(--blue-bright);
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.8);
  }}
  .modal-caption {{
    margin-top: 12px;
    color: var(--white);
    font-size: 14px;
  }}
  .modal-close {{
    position: fixed;
    top: 18px;
    right: 26px;
    font-size: 28px;
    color: var(--white);
    cursor: pointer;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 10px;
    width: 42px;
    height: 42px;
    line-height: 38px;
    text-align: center;
  }}
  .muted {{ color: var(--text-muted); }}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div>
      <div class="brand-tag">Nexo QA Bot v1.0 &bull; Auditoria Automatizada</div>
      <h1>Relatório de Qualidade, Desempenho e Segurança</h1>
      <div class="hero-meta">
        <span><strong>Execução:</strong> <code>{_esc(report.run_id)}</code></span>
        <span><strong>Modo:</strong> <code>{_esc(report.mode)}</code></span>
        <span><strong>Package:</strong> <code>{_esc(report.package_name)}</code></span>
        <span><strong>Dispositivo:</strong> <code>{_esc(report.device_id)}</code> ({_esc(env_badge)})</span>
        <span><strong>Início:</strong> {_esc(report.started_at)}</span>
        <span><strong>Duração total:</strong> {_esc(f"{report.duration:.2f}s")}</span>
      </div>
    </div>
    <div class="hero-actions">
      <a class="btn btn-primary" href="report.json" target="_blank">Exportação JSON</a>
      <a class="btn" href="#ui-tests">Testes UI ({ui["passed"]}/{ui["total"]})</a>
      <a class="btn" href="#findings">Achados ({len(all_findings)})</a>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Testes UI Aprovados</div>
      <div class="kpi-value" style="color: var(--pass);">{ui["passed"]} / {ui["total"]}</div>
      <div class="kpi-sub">Taxa: {ui["pass_rate"]:.2f}%</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Reprovados</div>
      <div class="kpi-value" style="color: var(--fail);">{ui["failed"]}</div>
      <div class="kpi-sub">Falhas funcionais confirmadas</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Inconclusivos</div>
      <div class="kpi-value" style="color: var(--warn);">{ui["inconclusive"]}</div>
      <div class="kpi-sub">Duração UI: {ui["duration"]:.2f}s</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Crítica / Alta</div>
      <div class="kpi-value" style="color: var(--fail);">{sev[SEVERITY_CRITICAL] + sev[SEVERITY_HIGH]}</div>
      <div class="kpi-sub">Crítica: {sev[SEVERITY_CRITICAL]} &bull; Alta: {sev[SEVERITY_HIGH]}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Média / Baixa</div>
      <div class="kpi-value" style="color: var(--blue-ice);">{sev[SEVERITY_MEDIUM] + sev[SEVERITY_LOW]}</div>
      <div class="kpi-sub">Média: {sev[SEVERITY_MEDIUM]} &bull; Baixa: {sev[SEVERITY_LOW]}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Classificação Segurança/QA</div>
      <div class="kpi-value">{cls_counts[CLASS_CONFIRMADA]} conf.</div>
      <div class="kpi-sub">Susp: {cls_counts[CLASS_SUSPEITA]} &bull; FP: {cls_counts[CLASS_FALSO_POSITIVO]} &bull; N/Exec: {cls_counts[CLASS_NAO_EXECUTADA]}</div>
    </div>
  </section>

  <section class="section">
    <h2>Resumo dos Módulos</h2>
    <div class="module-grid">
      {module_cards}
    </div>
  </section>

  <section class="section" id="ui-tests">
    <h2>Testes Funcionais de Interface (Android UI) <span class="muted" style="font-size:13px;">Clique nos screenshots para ampliar</span></h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Cenário</th>
          <th>Status</th>
          <th>Duração</th>
          <th>Descrição</th>
          <th>Evidência</th>
        </tr>
      </thead>
      <tbody>
        {ui_rows}
      </tbody>
    </table>
  </section>

  {logcat_section}
  {perf_section}
  {static_section}
  {security_section}

  <section class="section" id="findings">
    <h2>Todos os Achados por Severidade e Classificação</h2>
    <div class="pill-bar" id="finding-filters">
      <button class="filter-btn active" data-filter="ALL">Todos ({len(all_findings)})</button>
      <button class="filter-btn" data-filter="CONFIRMADA">Confirmadas ({cls_counts[CLASS_CONFIRMADA]})</button>
      <button class="filter-btn" data-filter="SUSPEITA">Suspeitas ({cls_counts[CLASS_SUSPEITA]})</button>
      <button class="filter-btn" data-filter="FALSO_POSITIVO">Falsos Positivos ({cls_counts[CLASS_FALSO_POSITIVO]})</button>
      <button class="filter-btn" data-filter="NAO_EXECUTADA">Não Executadas ({cls_counts[CLASS_NAO_EXECUTADA]})</button>
      <button class="filter-btn" data-filter="APROVADA">Aprovadas ({cls_counts[CLASS_APROVADA]})</button>
    </div>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Módulo</th>
          <th>Severidade</th>
          <th>Classificação</th>
          <th>Achado e Evidência</th>
          <th>Recomendação</th>
        </tr>
      </thead>
      <tbody id="findings-tbody">
        {findings_rows}
      </tbody>
    </table>
  </section>

  <section class="section" id="recommendations">
    <h2>Recomendações Técnicas Priorizadas</h2>
    <table>
      <thead>
        <tr>
          <th>Prioridade</th>
          <th>Origem</th>
          <th>Classificação</th>
          <th>Recomendação</th>
        </tr>
      </thead>
      <tbody>
        {rec_rows}
      </tbody>
    </table>
  </section>

  <section class="section" id="history">
    <h2>Histórico de Execuções (Sem Sobrescrita)</h2>
    <table>
      <thead>
        <tr>
          <th>Execução</th>
          <th>Modo</th>
          <th>Início</th>
          <th>UI (Pass/Total)</th>
          <th>Crítica/Alta</th>
          <th>Duração</th>
          <th>Relatórios</th>
        </tr>
      </thead>
      <tbody>
        {history_rows}
      </tbody>
    </table>
  </section>
</div>

<div class="modal" id="imgModal" onclick="closeModal()">
  <button class="modal-close" type="button" onclick="closeModal()">&times;</button>
  <img id="modalImg" src="" alt="Evidência">
  <div class="modal-caption" id="modalCaption"></div>
</div>

<script>
  function openModal(src, caption) {{
    const modal = document.getElementById('imgModal');
    document.getElementById('modalImg').src = src;
    document.getElementById('modalCaption').textContent = caption;
    modal.classList.add('open');
  }}
  function closeModal() {{
    document.getElementById('imgModal').classList.remove('open');
  }}
  document.addEventListener('keydown', function(ev) {{
    if (ev.key === 'Escape') closeModal();
  }});

  document.querySelectorAll('#finding-filters .filter-btn').forEach(function(btn) {{
    btn.addEventListener('click', function() {{
      document.querySelectorAll('#finding-filters .filter-btn').forEach(function(b) {{
        b.classList.remove('active');
      }});
      btn.classList.add('active');
      const target = btn.getAttribute('data-filter');
      document.querySelectorAll('#findings-tbody tr').forEach(function(row) {{
        const cls = row.getAttribute('data-classification');
        row.style.display = (target === 'ALL' || cls === target) ? '' : 'none';
      }});
    }});
  }});
</script>
</body>
</html>
"""

    def _render_module_cards(self, report: AuditReport) -> str:
        cards: list[str] = []
        for mod in report.modules:
            cards.append(
                f'<div class="module-card">'
                f'<div class="module-card-head"><h3>{_esc(mod.title)}</h3>{_badge_for_status(mod.status)}</div>'
                f'<p>{_esc(mod.summary)}</p>'
                f'<p class="muted" style="margin-top:6px;font-size:12px;">Duração: {mod.duration:.2f}s</p>'
                f"</div>"
            )
        return "\n".join(cards) or '<p class="muted">Nenhum módulo registrado.</p>'

    def _render_ui_rows(self, report: AuditReport, run_dir: Path) -> str:
        if not report.ui_results:
            return '<tr><td colspan="6" class="muted">Testes de interface não executados nesta auditoria.</td></tr>'
        rows: list[str] = []
        for res in report.ui_results:
            ev_html = '<span class="muted">Sem captura</span>'
            if res.evidence:
                rel = _rel_href(res.evidence, run_dir)
                cap = f"{res.test_id} — {res.name} ({res.status})"
                ev_html = (
                    f'<img class="thumb" src="{_esc(rel)}" alt="{_esc(res.test_id)}" '
                    f'onclick="openModal(\'{_esc(rel)}\', \'{_esc(cap)}\')">'
                    f'<div style="margin-top:4px;"><a href="{_esc(rel)}" target="_blank">Abrir imagem</a></div>'
                )
            rows.append(
                f"<tr>"
                f"<td><code>{_esc(res.test_id)}</code></td>"
                f"<td>{_esc(res.name)}</td>"
                f"<td>{_badge_for_status(res.status)}</td>"
                f"<td>{res.duration:.2f}s</td>"
                f"<td>{_esc(res.description)}</td>"
                f"<td>{ev_html}</td>"
                f"</tr>"
            )
        return "\n".join(rows)

    def _render_finding_rows(self, findings: list[Any]) -> str:
        if not findings:
            return '<tr><td colspan="6" class="muted">Nenhum achado registrado.</td></tr>'
        rows: list[str] = []
        for f in findings:
            ev_block = ""
            if f.location:
                ev_block += f'<div><span class="muted">Local:</span> <code>{_esc(f.location)}</code></div>'
            if f.evidence:
                ev_block += f"<pre>{_esc(f.evidence)}</pre>"
            rows.append(
                f'<tr data-classification="{_esc(f.classification)}">'
                f"<td><code>{_esc(f.finding_id)}</code></td>"
                f"<td><code>{_esc(f.module)}</code></td>"
                f"<td>{_badge_for_severity(f.severity)}</td>"
                f"<td>{_badge_for_class(f.classification)}</td>"
                f"<td><strong>{_esc(f.title)}</strong><div>{_esc(f.description)}</div>{ev_block}</td>"
                f"<td>{_esc(f.recommendation)}</td>"
                f"</tr>"
            )
        return "\n".join(rows)

    def _render_logcat_section(self, mod: Any, run_dir: Path) -> str:
        if not mod:
            return ""
        m = mod.metrics or {}
        log_file = m.get("sanitized_log_file", "")
        link_html = ""
        if log_file:
            rel = _rel_href(log_file, run_dir)
            link_html = f'<a class="btn" href="{_esc(rel)}" target="_blank">Abrir logcat sanitizado</a>'
        return f"""
  <section class="section" id="logcat">
    <h2>Logcat Analyzer {_badge_for_status(mod.status)}</h2>
    <div class="stat-row">
      <div class="stat-box"><span>Linhas do App</span><strong>{m.get("app_lines", 0)}</strong></div>
      <div class="stat-box"><span>Crashes</span><strong>{m.get("crashes", 0)}</strong></div>
      <div class="stat-box"><span>ANRs</span><strong>{m.get("anrs", 0)}</strong></div>
      <div class="stat-box"><span>Exceções Flutter</span><strong>{m.get("flutter_exceptions", 0)}</strong></div>
      <div class="stat-box"><span>Ruído OS/Emulador Filtrado</span><strong>{m.get("os_emulator_noise_filtered", 0)}</strong></div>
    </div>
    <p class="muted">{_esc(mod.summary)}</p>
    {link_html}
  </section>"""

    def _render_performance_section(self, mod: Any) -> str:
        if not mod:
            return ""
        m = mod.metrics or {}
        caveat = ""
        if m.get("is_emulator") or m.get("is_debuggable"):
            caveat = (
                '<div class="callout"><strong>Contexto Emulador / Debug:</strong> '
                "As métricas abaixo foram coletadas em emulador Android e/ou build debuggable. "
                "Taxas de jank e consumo base de memória incluem sobrecarga do ambiente de desenvolvimento "
                "e devem ser confirmadas com <code>flutter run --profile</code> em dispositivo físico.</div>"
            )
        return f"""
  <section class="section" id="performance">
    <h2>Performance Monitor {_badge_for_status(mod.status)}</h2>
    {caveat}
    <div class="stat-row">
      <div class="stat-box"><span>PSS Médio</span><strong>{m.get("avg_pss_mb", 0):.1f} MB</strong></div>
      <div class="stat-box"><span>Pico PSS</span><strong>{m.get("peak_pss_mb", 0):.1f} MB</strong></div>
      <div class="stat-box"><span>Variação Sessão</span><strong>{m.get("pss_growth_mb", 0):+.1f} MB</strong></div>
      <div class="stat-box"><span>Frames Totais</span><strong>{m.get("total_frames", 0)}</strong></div>
      <div class="stat-box"><span>Janky Frames</span><strong>{m.get("janky_pct", 0):.2f}%</strong></div>
      <div class="stat-box"><span>Render p90 / p95</span><strong>{m.get("p90_ms", 0)} / {m.get("p95_ms", 0)} ms</strong></div>
    </div>
    <p class="muted">{_esc(mod.summary)}</p>
  </section>"""

    def _render_static_section(self, mod: Any) -> str:
        if not mod:
            return ""
        m = mod.metrics or {}
        analyze_counts = (m.get("analyze") or {}).get("counts") or {}
        tests = m.get("tests") or {}
        cov = m.get("coverage") or {}
        cov_pct = cov.get("coverage_pct")
        cov_display = f"{cov_pct:.2f}%" if isinstance(cov_pct, (int, float)) else "N/A"
        cov_bar = (
            f'<div class="progress-wrap"><div class="progress-fill" style="width:{min(max(cov_pct, 0), 100)}%;"></div></div>'
            if isinstance(cov_pct, (int, float))
            else ""
        )
        return f"""
  <section class="section" id="static">
    <h2>Static Analysis (Flutter Analyze, Tests &amp; Coverage) {_badge_for_status(mod.status)}</h2>
    <div class="stat-row">
      <div class="stat-box"><span>Analyze Erros</span><strong>{analyze_counts.get("errors", 0)}</strong></div>
      <div class="stat-box"><span>Analyze Avisos</span><strong>{analyze_counts.get("warnings", 0)}</strong></div>
      <div class="stat-box"><span>Infos / Depreciadas</span><strong>{analyze_counts.get("infos", 0)} ({analyze_counts.get("deprecated_apis", 0)} dep.)</strong></div>
      <div class="stat-box"><span>Flutter Tests</span><strong>{tests.get("passed", 0)} / {tests.get("total", 0)}</strong></div>
      <div class="stat-box"><span>Cobertura LCOV</span><strong>{cov_display}</strong>{cov_bar}</div>
    </div>
    <p class="muted">{_esc(mod.summary)}</p>
  </section>"""

    def _render_security_section(self, mod: Any) -> str:
        if not mod:
            return ""
        m = mod.metrics or {}
        deps = m.get("dependencies") or {}
        emu = m.get("firestore_emulator_tests") or {}
        sec_findings = mod.findings or []
        confirmed = sum(1 for f in sec_findings if f.classification == CLASS_CONFIRMADA)
        suspected = sum(1 for f in sec_findings if f.classification == CLASS_SUSPEITA)
        fp = sum(1 for f in sec_findings if f.classification == CLASS_FALSO_POSITIVO)
        not_exec = sum(1 for f in sec_findings if f.classification == CLASS_NAO_EXECUTADA)

        return f"""
  <section class="section" id="security">
    <h2>Security Scanner {_badge_for_status(mod.status)}</h2>
    <div class="stat-row">
      <div class="stat-box"><span>Confirmadas</span><strong style="color:var(--fail);">{confirmed}</strong></div>
      <div class="stat-box"><span>Suspeitas</span><strong style="color:var(--warn);">{suspected}</strong></div>
      <div class="stat-box"><span>Falsos Positivos</span><strong style="color:var(--fp);">{fp}</strong></div>
      <div class="stat-box"><span>Não Executadas</span><strong>{not_exec}</strong></div>
      <div class="stat-box"><span>Dependências Auditadas</span><strong>{deps.get("pub_packages", 0)} Pub / {deps.get("npm_packages", 0)} npm</strong></div>
      <div class="stat-box"><span>Emulator Suite Regras</span><strong>{"Executado" if emu.get("executed") else "Não executado"}</strong></div>
    </div>
    <p class="muted">{_esc(mod.summary)}</p>
  </section>"""

    def _render_recommendation_rows(self, recs: list[dict[str, Any]]) -> str:
        if not recs:
            return '<tr><td colspan="4" class="muted">Nenhuma ação corretiva pendente.</td></tr>'
        rows: list[str] = []
        for rec in recs:
            rows.append(
                f"<tr>"
                f"<td>{_badge_for_severity(rec.get('priority', 'INFO'))}</td>"
                f"<td><code>{_esc(rec.get('finding_id'))}</code> ({_esc(rec.get('module'))})</td>"
                f"<td>{_badge_for_class(rec.get('classification', ''))}</td>"
                f"<td><strong>{_esc(rec.get('title'))}</strong><div>{_esc(rec.get('recommendation'))}</div></td>"
                f"</tr>"
            )
        return "\n".join(rows)

    def _render_history_rows(
        self, history: list[dict[str, Any]], run_dir: Path, current_run_id: str
    ) -> str:
        if not history:
            return '<tr><td colspan="7" class="muted">Sem histórico anterior.</td></tr>'
        rows: list[str] = []
        for item in reversed(history[-25:]):
            rid = item.get("run_id", "")
            marker = " <strong>(atual)</strong>" if rid == current_run_id else ""
            html_abs = item.get("html_abs", "")
            rel_link = _rel_href(html_abs, run_dir) if html_abs else item.get("html_rel", "")
            rows.append(
                f"<tr>"
                f"<td><code>{_esc(rid)}</code>{marker}</td>"
                f"<td><code>{_esc(item.get('mode', ''))}</code></td>"
                f"<td>{_esc(item.get('started_at', ''))}</td>"
                f"<td>{item.get('ui_passed', 0)} / {item.get('ui_total', 0)} ({item.get('ui_pass_rate', 0):.1f}%)</td>"
                f"<td>{item.get('critical_high', 0)}</td>"
                f"<td>{item.get('duration', 0):.2f}s</td>"
                f'<td><a href="{_esc(rel_link)}" target="_blank">Abrir HTML</a></td>'
                f"</tr>"
            )
        return "\n".join(rows)


def open_html_report(html_path: Path) -> bool:
    """Abre o relatório HTML no navegador padrão de forma segura."""
    try:
        uri = Path(html_path).resolve().as_uri()
        return bool(webbrowser.open(uri))
    except Exception:
        return False
