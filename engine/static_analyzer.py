"""Analisador estático e de testes automatizados Flutter (`flutter analyze` e `flutter test`)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any

from engine.models import (
    CLASS_APROVADA,
    CLASS_CONFIRMADA,
    CLASS_NAO_EXECUTADA,
    CLASS_SUSPEITA,
    Finding,
    ModuleReport,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)


_ANALYZE_LINE_RE = re.compile(
    r"^\s*(error|warning|info)\s+(?:•|-)\s+(.+?)\s+(?:•|-)\s+(.+?:\d+:\d+)\s+(?:•|-)\s+([A-Za-z0-9_]+)\s*$"
)


def parse_analyze_output(output: str) -> dict[str, Any]:
    """Interpreta a saída do `flutter analyze` separando erros, avisos, infos e APIs depreciadas."""
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    infos: list[dict[str, str]] = []
    deprecated_apis: list[dict[str, str]] = []

    for raw_line in (output or "").splitlines():
        match = _ANALYZE_LINE_RE.match(raw_line)
        if not match:
            continue
        level, message, location, rule = match.groups()
        item = {
            "level": level.lower(),
            "message": message.strip(),
            "location": location.strip(),
            "rule": rule.strip(),
        }
        rule_lower = item["rule"].lower()
        msg_lower = item["message"].lower()

        if "deprecated" in rule_lower or "is deprecated" in msg_lower:
            deprecated_apis.append(item)

        if item["level"] == "error":
            errors.append(item)
        elif item["level"] == "warning":
            warnings.append(item)
        else:
            infos.append(item)

    return {
        "errors": errors,
        "warnings": warnings,
        "infos": infos,
        "deprecated_apis": deprecated_apis,
        "counts": {
            "errors": len(errors),
            "warnings": len(warnings),
            "infos": len(infos),
            "deprecated_apis": len(deprecated_apis),
            "total": len(errors) + len(warnings) + len(infos),
        },
    }


def parse_flutter_test_machine(output: str) -> dict[str, Any]:
    """Interpreta a saída NDJSON de `flutter test --machine`."""
    tests_by_id: dict[int, dict[str, Any]] = {}
    failed_tests: list[dict[str, str]] = []
    errors_by_id: dict[int, list[str]] = {}
    passed = 0
    failed = 0
    errored = 0
    skipped = 0
    suite_success: bool | None = None

    for line in (output or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        ev_type = event.get("type")
        if ev_type == "testStart":
            test_obj = event.get("test") or {}
            tid = test_obj.get("id")
            if tid is not None:
                tests_by_id[tid] = test_obj
        elif ev_type == "error":
            tid = event.get("testID")
            err_msg = str(event.get("error", "")).strip()
            if tid is not None and err_msg:
                errors_by_id.setdefault(tid, []).append(err_msg)
        elif ev_type == "testDone":
            if event.get("hidden"):
                continue
            tid = event.get("testID")
            test_obj = tests_by_id.get(tid, {})
            name = str(test_obj.get("name", f"test-{tid}"))
            if name.startswith("loading "):
                continue
            if event.get("skipped"):
                skipped += 1
                continue
            result = event.get("result")
            if result == "success":
                passed += 1
            elif result == "failure":
                failed += 1
                failed_tests.append(
                    {
                        "name": name,
                        "error": "\n".join(errors_by_id.get(tid, []))[:400],
                    }
                )
            elif result == "error":
                errored += 1
                failed_tests.append(
                    {
                        "name": name,
                        "error": "\n".join(errors_by_id.get(tid, []))[:400],
                    }
                )
        elif ev_type == "done":
            suite_success = event.get("success")

    total = passed + failed + errored + skipped
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errored,
        "skipped": skipped,
        "suite_success": suite_success,
        "failed_tests": failed_tests,
    }


def parse_lcov(lcov_text: str) -> dict[str, Any]:
    """Calcula métricas de cobertura a partir de um arquivo `lcov.info`."""
    files: list[dict[str, Any]] = []
    current_file: str | None = None
    lf: int = 0
    lh: int = 0

    for raw_line in (lcov_text or "").splitlines():
        line = raw_line.strip()
        if line.startswith("SF:"):
            current_file = line[3:].replace("\\", "/")
            lf = 0
            lh = 0
        elif line.startswith("LF:"):
            try:
                lf = int(line[3:])
            except ValueError:
                lf = 0
        elif line.startswith("LH:"):
            try:
                lh = int(line[3:])
            except ValueError:
                lh = 0
        elif line == "end_of_record" and current_file is not None:
            if lf > 0:
                pct = round((float(lh) / float(lf)) * 100.0, 2)
            else:
                pct = 100.0
            files.append(
                {
                    "file": current_file,
                    "lines_found": lf,
                    "lines_hit": lh,
                    "coverage_pct": pct,
                }
            )
            current_file = None

    total_found: int = sum(item["lines_found"] for item in files)
    total_hit: int = sum(item["lines_hit"] for item in files)
    if total_found > 0:
        overall_pct = round((float(total_hit) / float(total_found)) * 100.0, 2)
    else:
        overall_pct = 0.0
    lowest = sorted(files, key=lambda item: item["coverage_pct"])[:5]

    return {
        "files_count": len(files),
        "lines_found": total_found,
        "lines_hit": total_hit,
        "coverage_pct": overall_pct,
        "lowest_files": lowest,
    }


class StaticAnalyzer:
    """Executa análise estática e suíte de testes Dart/Flutter sem alterar o app auditado."""

    def __init__(
        self,
        app_path: Path,
        flutter_cmd: str | None,
        output_dir: Path | None = None,
    ):
        self.app_path = Path(app_path)
        self.flutter_cmd = flutter_cmd
        self.output_dir = Path(output_dir) if output_dir else None

    def run(self, include_tests: bool = True) -> ModuleReport:
        """Executa `flutter analyze` e (no modo completo) `flutter test --machine --coverage`."""
        t0 = time.monotonic()

        if not self.app_path.is_dir():
            return ModuleReport(
                module="static",
                title="Static Analysis",
                status="NAO_EXECUTADA",
                summary=f"Diretório do aplicativo não encontrado: {self.app_path}",
                duration=round(time.monotonic() - t0, 2),
                findings=[
                    Finding(
                        finding_id="STAT-000",
                        module="static",
                        title="Aplicativo alvo inacessível para análise estática",
                        description=f"Caminho ausente: {self.app_path}",
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        recommendation="Verifique o parâmetro --app-path.",
                    )
                ],
            )

        if not self.flutter_cmd:
            return ModuleReport(
                module="static",
                title="Static Analysis",
                status="NAO_EXECUTADA",
                summary="Flutter SDK não encontrado no ambiente.",
                duration=round(time.monotonic() - t0, 2),
                findings=[
                    Finding(
                        finding_id="STAT-000",
                        module="static",
                        title="Flutter SDK indisponível",
                        description="Executável do Flutter não localizado.",
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        recommendation="Configure --flutter-sdk ou adicione flutter ao PATH.",
                    )
                ],
            )

        findings: list[Finding] = []
        notes: list[str] = [
            "APIs depreciadas reportadas pelo Dart Analyzer são classificadas como dívida técnica informativa, nunca como vulnerabilidades de segurança."
        ]

        # 1. flutter analyze
        analyze_data = self._run_analyze(findings)

        # 2. flutter test --machine --coverage
        if include_tests:
            test_data, coverage_data = self._run_tests_with_coverage(findings)
        else:
            test_data = {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
            coverage_data = {"files_count": 0, "lines_found": 0, "lines_hit": 0, "coverage_pct": None}
            findings.append(
                Finding(
                    finding_id="STAT-TEST-SKIP",
                    module="static",
                    title="Testes unitários/widget Flutter não executados no modo rápido",
                    description="No modo rápido (--mode quick), `flutter test --machine --coverage` é omitido para priorizar agilidade.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Execute `--mode full` para rodar a suíte completa e coletar cobertura LCOV.",
                )
            )

        counts = analyze_data.get("counts", {})
        err_count = counts.get("errors", 0)
        warn_count = counts.get("warnings", 0)
        info_count = counts.get("infos", 0)
        dep_count = counts.get("deprecated_apis", 0)

        test_failed = test_data.get("failed", 0) + test_data.get("errors", 0)
        test_passed = test_data.get("passed", 0)
        test_total = test_data.get("total", 0)
        cov_pct = coverage_data.get("coverage_pct")

        if err_count > 0 or test_failed > 0:
            status = "FALHA"
        elif warn_count > 0:
            status = "ATENCAO"
        else:
            status = "OK"

        cov_str = f"{cov_pct:.2f}%" if isinstance(cov_pct, (int, float)) else "N/A"
        summary = (
            f"Analyze: {err_count} erros, {warn_count} avisos, {info_count} infos ({dep_count} APIs depreciadas) | "
            f"Testes Flutter: {test_passed}/{test_total} aprovados | Cobertura: {cov_str}"
        )

        return ModuleReport(
            module="static",
            title="Static Analysis",
            status=status,
            summary=summary,
            duration=round(time.monotonic() - t0, 2),
            findings=findings,
            metrics={
                "analyze": {
                    "counts": counts,
                    "errors_sample": analyze_data.get("errors", [])[:10],
                    "warnings_sample": analyze_data.get("warnings", [])[:10],
                    "infos_sample": analyze_data.get("infos", [])[:10],
                },
                "tests": test_data,
                "coverage": coverage_data,
            },
            notes=notes,
        )

    def _run_analyze(self, findings: list[Finding]) -> dict[str, Any]:
        try:
            proc = subprocess.run(
                [self.flutter_cmd, "analyze"],
                cwd=str(self.app_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
                check=False,
            )
            combined_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            parsed = parse_analyze_output(combined_out)
        except (subprocess.SubprocessError, OSError) as error:
            findings.append(
                Finding(
                    finding_id="STAT-ANALYZE-ERR",
                    module="static",
                    title="Falha ao executar flutter analyze",
                    description=str(error),
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Verifique a instalação do Flutter SDK e permissões do workspace.",
                )
            )
            return {"counts": {"errors": 0, "warnings": 0, "infos": 0, "deprecated_apis": 0, "total": 0}}

        counts = parsed["counts"]
        if counts["errors"] > 0:
            sample = "; ".join(
                f"{e['location']} ({e['rule']}): {e['message']}"
                for e in parsed["errors"][:5]
            )
            findings.append(
                Finding(
                    finding_id="STAT-001",
                    module="static",
                    title=f"{counts['errors']} erro(s) de análise estática detectado(s)",
                    description="Erros reportados pelo compilador/analisador Dart impedem qualidade mínima de build.",
                    severity=SEVERITY_HIGH,
                    classification=CLASS_CONFIRMADA,
                    evidence=sample,
                    recommendation="Corrigir todos os erros de compilação/lint antes de publicar.",
                )
            )

        if counts["warnings"] > 0:
            sample = "; ".join(
                f"{w['location']} ({w['rule']}): {w['message']}"
                for w in parsed["warnings"][:5]
            )
            findings.append(
                Finding(
                    finding_id="STAT-002",
                    module="static",
                    title=f"{counts['warnings']} aviso(s) do flutter analyze",
                    description="Avisos estáticos podem indicar código morto, casts arriscados ou bugs latentes.",
                    severity=SEVERITY_MEDIUM,
                    classification=CLASS_CONFIRMADA,
                    evidence=sample,
                    recommendation="Revisar e resolver os avisos apontados pelo analisador.",
                )
            )

        non_dep_infos = counts["infos"] - counts["deprecated_apis"]
        if counts["deprecated_apis"] > 0:
            sample = "; ".join(
                f"{d['location']} ({d['rule']})"
                for d in parsed["deprecated_apis"][:5]
            )
            findings.append(
                Finding(
                    finding_id="STAT-003",
                    module="static",
                    title=f"{counts['deprecated_apis']} uso(s) de APIs depreciadas (informativo)",
                    description=(
                        "O Flutter SDK atual sinalizou uso de APIs marcadas como depreciadas "
                        "(ex.: migrações futuras do Material/SDK). Não constitui vulnerabilidade."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    evidence=sample,
                    recommendation="Planejar migração gradual conforme janela de manutenção do Flutter SDK.",
                )
            )

        if non_dep_infos > 0:
            findings.append(
                Finding(
                    finding_id="STAT-004",
                    module="static",
                    title=f"{non_dep_infos} sugestão(ões) informativa(s) de lint",
                    description="Sugestões de estilo/lint reportadas pelo `flutter analyze`.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Aplicar ajustes de estilo quando oportuno.",
                )
            )

        if counts["total"] == 0:
            findings.append(
                Finding(
                    finding_id="STAT-001",
                    module="static",
                    title="flutter analyze sem apontamentos",
                    description="Nenhum erro, aviso ou informação encontrado na análise estática.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Manter análise estática no CI.",
                )
            )

        return parsed

    def _run_tests_with_coverage(
        self, findings: list[Finding]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        lcov_path: Path | None = None
        cmd = [self.flutter_cmd, "test", "--machine", "--coverage"]
        if self.output_dir is not None:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            lcov_path = self.output_dir / "lcov.info"
            cmd.extend(["--coverage-path", str(lcov_path)])

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.app_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
                check=False,
            )
            test_data = parse_flutter_test_machine(proc.stdout or "")
        except (subprocess.SubprocessError, OSError) as error:
            findings.append(
                Finding(
                    finding_id="STAT-TEST-ERR",
                    module="static",
                    title="Falha ao executar flutter test --machine --coverage",
                    description=str(error),
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Executar `flutter test` manualmente para verificar o ambiente Dart.",
                )
            )
            return (
                {"total": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0},
                {"files_count": 0, "lines_found": 0, "lines_hit": 0, "coverage_pct": None},
            )

        coverage_data: dict[str, Any] = {
            "files_count": 0,
            "lines_found": 0,
            "lines_hit": 0,
            "coverage_pct": None,
            "lowest_files": [],
        }
        if lcov_path and lcov_path.is_file():
            coverage_data = parse_lcov(lcov_path.read_text(encoding="utf-8", errors="replace"))
            coverage_data["lcov_file"] = str(lcov_path)

        total = test_data["total"]
        failed = test_data["failed"] + test_data["errors"]
        if total == 0:
            findings.append(
                Finding(
                    finding_id="STAT-005",
                    module="static",
                    title="Nenhum teste unitário/widget reportado pelo runner",
                    description="A execução de `flutter test --machine` não retornou casos concluídos.",
                    severity=SEVERITY_LOW,
                    classification=CLASS_SUSPEITA,
                    evidence=(proc.stderr or "")[:300],
                    recommendation="Verificar a estrutura da pasta `test/` do aplicativo.",
                )
            )
        elif failed > 0:
            failed_names = ", ".join(t["name"] for t in test_data["failed_tests"][:5])
            findings.append(
                Finding(
                    finding_id="STAT-005",
                    module="static",
                    title=f"{failed} falha(s) na suíte `flutter test`",
                    description=f"Foram executados {total} testes: {test_data['passed']} aprovados e {failed} reprovados.",
                    severity=SEVERITY_HIGH,
                    classification=CLASS_CONFIRMADA,
                    evidence=failed_names,
                    recommendation="Corrigir os testes unitários/widget que falharam antes de avançar para release.",
                )
            )
        else:
            cov_pct = coverage_data.get("coverage_pct")
            cov_msg = (
                f" Cobertura LCOV: {cov_pct:.2f}% ({coverage_data['lines_hit']}/{coverage_data['lines_found']} linhas)."
                if isinstance(cov_pct, (int, float))
                else ""
            )
            findings.append(
                Finding(
                    finding_id="STAT-005",
                    module="static",
                    title=f"Todos os {test_data['passed']}/{total} testes Flutter passaram",
                    description=f"Suíte unitária e de widgets validada com sucesso.{cov_msg}",
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Expandir cobertura para módulos críticos abaixo de 70% quando aplicável.",
                )
            )

        return test_data, coverage_data
