"""Modelos de dados compartilhados entre os módulos de auditoria."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from engine.result import TestResult
from engine.sanitizer import sanitize_dict, sanitize_text


SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"
SEVERITY_INFO = "INFO"

SEVERITY_ORDER: dict[str, int] = {
    SEVERITY_CRITICAL: 0,
    SEVERITY_HIGH: 1,
    SEVERITY_MEDIUM: 2,
    SEVERITY_LOW: 3,
    SEVERITY_INFO: 4,
}

SEVERITY_LABELS: dict[str, str] = {
    SEVERITY_CRITICAL: "Crítica",
    SEVERITY_HIGH: "Alta",
    SEVERITY_MEDIUM: "Média",
    SEVERITY_LOW: "Baixa",
    SEVERITY_INFO: "Informativa",
}

CLASS_CONFIRMADA = "CONFIRMADA"
CLASS_SUSPEITA = "SUSPEITA"
CLASS_FALSO_POSITIVO = "FALSO_POSITIVO"
CLASS_NAO_EXECUTADA = "NAO_EXECUTADA"
CLASS_APROVADA = "APROVADA"

CLASSIFICATION_LABELS: dict[str, str] = {
    CLASS_CONFIRMADA: "Confirmada",
    CLASS_SUSPEITA: "Suspeita",
    CLASS_FALSO_POSITIVO: "Falso positivo",
    CLASS_NAO_EXECUTADA: "Não executada",
    CLASS_APROVADA: "Aprovada",
}


@dataclass
class Finding:
    """Representa um achado técnico, anomalia ou verificação de auditoria."""

    finding_id: str
    module: str
    title: str
    description: str
    severity: str = SEVERITY_INFO
    classification: str = CLASS_SUSPEITA
    evidence: str = ""
    recommendation: str = ""
    location: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o achado com sanitização automática."""
        return {
            "finding_id": self.finding_id,
            "module": self.module,
            "title": sanitize_text(self.title),
            "description": sanitize_text(self.description),
            "severity": self.severity,
            "severity_label": SEVERITY_LABELS.get(self.severity, self.severity),
            "classification": self.classification,
            "classification_label": CLASSIFICATION_LABELS.get(
                self.classification, self.classification
            ),
            "evidence": sanitize_text(self.evidence),
            "recommendation": sanitize_text(self.recommendation),
            "location": sanitize_text(self.location),
            "metadata": sanitize_dict(self.metadata),
        }


@dataclass
class ModuleReport:
    """Resultado consolidado de um módulo especializado da auditoria."""

    module: str
    title: str
    status: str  # OK, ATENCAO, FALHA, NAO_EXECUTADA
    summary: str
    duration: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório do módulo com sanitização."""
        return {
            "module": self.module,
            "title": sanitize_text(self.title),
            "status": self.status,
            "summary": sanitize_text(self.summary),
            "duration": round(self.duration, 2),
            "findings": [finding.to_dict() for finding in self.findings],
            "metrics": sanitize_dict(self.metrics),
            "notes": [sanitize_text(note) for note in self.notes],
        }


@dataclass
class AuditReport:
    """Relatório completo de uma execução de auditoria do Nexo QA Bot."""

    run_id: str
    mode: str
    started_at: str
    finished_at: str
    duration: float
    package_name: str
    device_id: str
    app_path: str
    device_info: dict[str, Any] = field(default_factory=dict)
    ui_results: list[TestResult] = field(default_factory=list)
    modules: list[ModuleReport] = field(default_factory=list)
    recommendations: list[dict[str, Any]] = field(default_factory=list)
    report_dir: str = ""
    html_path: str = ""
    json_path: str = ""

    def all_findings(self) -> list[Finding]:
        """Retorna todos os achados de todos os módulos ordenados por severidade."""
        items: list[Finding] = []
        for mod in self.modules:
            items.extend(mod.findings)
        items.sort(key=lambda item: SEVERITY_ORDER.get(item.severity, 99))
        return items

    def ui_summary(self) -> dict[str, Any]:
        """Calcula indicadores dos testes funcionais de interface."""
        total = len(self.ui_results)
        passed = sum(1 for item in self.ui_results if item.status == "PASS")
        failed = sum(1 for item in self.ui_results if item.status == "FAIL")
        inconclusive = sum(
            1
            for item in self.ui_results
            if item.status not in {"PASS", "FAIL"}
        )
        pass_rate = round((passed / total * 100.0), 2) if total else 0.0
        ui_duration = round(sum(item.duration for item in self.ui_results), 2)
        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "inconclusive": inconclusive,
            "pass_rate": pass_rate,
            "duration": ui_duration,
        }

    def severity_counts(self) -> dict[str, int]:
        """Conta achados por severidade (excluindo falsos positivos e não executadas)."""
        counts = {
            SEVERITY_CRITICAL: 0,
            SEVERITY_HIGH: 0,
            SEVERITY_MEDIUM: 0,
            SEVERITY_LOW: 0,
            SEVERITY_INFO: 0,
        }
        for finding in self.all_findings():
            if finding.classification in {CLASS_FALSO_POSITIVO, CLASS_NAO_EXECUTADA}:
                continue
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def classification_counts(self) -> dict[str, int]:
        """Conta achados por classificação de confiabilidade."""
        counts = {
            CLASS_CONFIRMADA: 0,
            CLASS_SUSPEITA: 0,
            CLASS_FALSO_POSITIVO: 0,
            CLASS_NAO_EXECUTADA: 0,
            CLASS_APROVADA: 0,
        }
        for finding in self.all_findings():
            counts[finding.classification] = (
                counts.get(finding.classification, 0) + 1
            )
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório completo para JSON."""
        return {
            "bot_version": "1.0.0",
            "run_id": self.run_id,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration": round(self.duration, 2),
            "package_name": self.package_name,
            "device_id": self.device_id,
            "app_path": self.app_path,
            "device_info": sanitize_dict(self.device_info),
            "ui_summary": self.ui_summary(),
            "severity_counts": self.severity_counts(),
            "classification_counts": self.classification_counts(),
            "ui_results": [
                sanitize_dict(
                    item.to_dict() if hasattr(item, "to_dict") else asdict(item)
                )
                for item in self.ui_results
            ],
            "modules": [mod.to_dict() for mod in self.modules],
            "recommendations": sanitize_dict(self.recommendations),
            "report_dir": self.report_dir,
            "html_path": self.html_path,
            "json_path": self.json_path,
            "generated_at": datetime.now().isoformat(),
        }
