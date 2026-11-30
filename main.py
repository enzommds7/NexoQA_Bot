"""Ponto de entrada centralizado do Nexo QA Bot v1.0."""

from __future__ import annotations

import argparse
from datetime import datetime
import sys
import time
from typing import Sequence

from engine.android import AndroidController
from engine.config import (
    AuditConfig,
    DEFAULT_APP_PATH,
    DEFAULT_DEVICE_ID,
    DEFAULT_FLUTTER_SDK,
    DEFAULT_PACKAGE_NAME,
    DEFAULT_PROJECT_ROOT,
)
from engine.logcat_analyzer import LogcatAnalyzer
from engine.models import (
    AuditReport,
    CLASS_NAO_EXECUTADA,
    Finding,
    ModuleReport,
    SEVERITY_INFO,
)
from engine.performance_monitor import PerformanceMonitor
from engine.report_engine import (
    ReportEngine,
    build_recommendations,
    create_run_dir,
    open_html_report,
)
from engine.result import TestResult
from engine.runner import TestRunner
from engine.security_scanner import SecurityScanner
from engine.static_analyzer import StaticAnalyzer

from tests.empty_search_test import test_empty_search
from tests.filter_test import test_job_filter
from tests.job_test import test_job_details
from tests.login_test import test_login_screen
from tests.password_test import test_password_visibility
from tests.search_test import test_job_search
from tests.validation_test import test_required_fields
from tests.visitor_test import test_visitor_navigation


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Interpreta argumentos de linha de comando para a auditoria."""
    parser = argparse.ArgumentParser(
        prog="nexo-qa-bot",
        description="Nexo QA Bot v1.0 — Auditoria automatizada UI, Logs, Desempenho, Estática e Segurança.",
    )
    parser.add_argument(
        "--mode",
        choices=["quick", "full"],
        default="full",
        help="Modo de execução: 'quick' (UI + Logcat + Perf + Analyze + Sec estática) ou 'full' (completo).",
    )
    parser.add_argument(
        "--app-path",
        default=str(DEFAULT_APP_PATH),
        help="Caminho raiz do aplicativo Flutter auditado.",
    )
    parser.add_argument(
        "--flutter-sdk",
        default=str(DEFAULT_FLUTTER_SDK),
        help="Diretório do Flutter SDK.",
    )
    parser.add_argument(
        "--device",
        default=DEFAULT_DEVICE_ID,
        help="ID do dispositivo/emulador ADB (padrão: emulator-5554).",
    )
    parser.add_argument(
        "--package",
        default=DEFAULT_PACKAGE_NAME,
        help="Package Android do aplicativo auditado.",
    )
    parser.add_argument(
        "--reports-dir",
        default=str(DEFAULT_PROJECT_ROOT / "reports"),
        help="Diretório de saída dos relatórios e histórico.",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Não abrir automaticamente o relatório HTML no navegador ao finalizar.",
    )
    parser.add_argument(
        "--skip-ui",
        action="store_true",
        help="Ignora testes UI/ADB e executa apenas análise estática e segurança.",
    )
    return parser.parse_args(argv)


def _not_executed_module(module: str, title: str, reason: str, finding_id: str) -> ModuleReport:
    return ModuleReport(
        module=module,
        title=title,
        status="NAO_EXECUTADA",
        summary=reason,
        findings=[
            Finding(
                finding_id=finding_id,
                module=module,
                title=f"{title} não executada",
                description=reason,
                severity=SEVERITY_INFO,
                classification=CLASS_NAO_EXECUTADA,
                recommendation="Conecte o emulador/dispositivo alvo e execute novamente.",
            )
        ],
    )


def run_audit(config: AuditConfig) -> AuditReport:
    """Orquestra todos os módulos de auditoria sem interromper em falhas parciais."""
    audit_start_dt = datetime.now()
    audit_t0 = time.monotonic()

    run_id, run_dir = create_run_dir(config.reports_dir)
    evidence_dir = run_dir / "evidence"

    print("=" * 56)
    print(f"          NEXO QA BOT v1.0  [{config.mode.upper()}]")
    print("=" * 56)
    print(f"[*] Execucao: {run_id}")
    print(f"[*] Pasta de saida: {run_dir}")

    ui_results: list[TestResult] = []
    modules: list[ModuleReport] = []
    device_info: dict = {}

    # 1. Fase Android: UI + Logcat + Performance
    if config.skip_ui:
        print("[*] --skip-ui ativo: pulando testes Android UI, Logcat e Performance.")
        modules.append(
            _not_executed_module(
                "logcat",
                "Logcat Analyzer",
                "Execução UI ignorada por --skip-ui.",
                "LOG-000",
            )
        )
        modules.append(
            _not_executed_module(
                "performance",
                "Performance Monitor",
                "Execução UI ignorada por --skip-ui.",
                "PERF-000",
            )
        )
    else:
        android = AndroidController(
            device_id=config.device_id,
            package_name=config.package_name,
            activity_name=config.activity_name,
            evidence_dir=evidence_dir,
        )
        print(f"[*] Verificando dispositivo Android ({config.device_id})...")

        if not android.is_connected():
            msg = f"Dispositivo '{config.device_id}' indisponível via ADB."
            print(f"[WARN] {msg} Continuando com análises estática e de segurança.")
            modules.append(_not_executed_module("logcat", "Logcat Analyzer", msg, "LOG-000"))
            modules.append(_not_executed_module("performance", "Performance Monitor", msg, "PERF-000"))
        else:
            print("[OK] Dispositivo conectado!")
            try:
                device_info = android.get_device_info()
            except Exception as err:
                print(f"[WARN] Falha ao coletar device_info: {err}")

            logcat = LogcatAnalyzer(
                android=android,
                package_name=config.package_name,
                output_dir=run_dir,
            )
            perf = PerformanceMonitor(
                android=android,
                package_name=config.package_name,
            )

            try:
                print("[*] Iniciando e validando primeiro plano do aplicativo...")
                android.launch_app()
                android.ensure_app_foreground()
            except Exception as err:
                print(f"[WARN] Falha ao iniciar/focar aplicativo: {err}")

            try:
                logcat.start()
            except Exception as err:
                print(f"[WARN] LogcatAnalyzer.start falhou: {err}")

            try:
                perf.reset_gfxinfo()
                perf.take_sample("baseline")
            except Exception as err:
                print(f"[WARN] Coleta inicial de performance falhou: {err}")

            completed_counter = 0

            def _on_test_done(_result: TestResult) -> None:
                nonlocal completed_counter
                completed_counter += 1
                if completed_counter == 4:
                    try:
                        perf.take_sample("mid_suite")
                    except Exception:
                        pass

            runner = TestRunner(android, on_test_complete=_on_test_done)
            runner.add_test(test_login_screen)
            runner.add_test(test_job_filter)
            runner.add_test(test_job_details)
            runner.add_test(test_job_search)
            runner.add_test(test_empty_search)
            runner.add_test(test_required_fields)
            runner.add_test(test_password_visibility)
            runner.add_test(test_visitor_navigation)

            try:
                ui_results = runner.run()
                runner.summary()
            except Exception as err:
                print(f"[ERRO] Falha inesperada no TestRunner: {err}")

            try:
                perf.take_sample("final")
                modules.append(perf.analyze())
            except Exception as err:
                print(f"[WARN] Falha no PerformanceMonitor: {err}")
                modules.append(
                    _not_executed_module(
                        "performance",
                        "Performance Monitor",
                        f"Erro durante coleta/análise: {err}",
                        "PERF-ERR",
                    )
                )

            try:
                modules.append(logcat.stop_and_analyze())
            except Exception as err:
                print(f"[WARN] Falha no LogcatAnalyzer: {err}")
                modules.append(
                    _not_executed_module(
                        "logcat",
                        "Logcat Analyzer",
                        f"Erro durante análise de logcat: {err}",
                        "LOG-ERR",
                    )
                )

    # 2. Análise Estática (flutter analyze + flutter test --machine --coverage)
    print("\n[*] Executando Static Analysis...")
    try:
        static_analyzer = StaticAnalyzer(
            app_path=config.app_path,
            flutter_cmd=config.resolve_flutter_path(),
            output_dir=run_dir,
        )
        static_report = static_analyzer.run(include_tests=(config.mode == "full"))
        modules.append(static_report)
        print(f"[STATIC] {static_report.status} — {static_report.summary}")
    except Exception as err:
        print(f"[WARN] Erro no StaticAnalyzer: {err}")
        modules.append(
            _not_executed_module(
                "static",
                "Static Analysis",
                f"Erro inesperado: {err}",
                "STAT-ERR",
            )
        )

    # 3. Scanner de Segurança
    print("\n[*] Executando Security Scanner...")
    try:
        security_scanner = SecurityScanner(
            app_path=config.app_path,
            package_name=config.package_name,
            device_info=device_info,
            tools_dir=config.project_root / ".tools",
            sandbox_dir=config.project_root / ".firestore_sandbox",
        )
        security_report = security_scanner.run(
            run_emulator_tests=(config.mode == "full")
        )
        modules.append(security_report)
        print(f"[SECURITY] {security_report.status} — {security_report.summary}")
    except Exception as err:
        print(f"[WARN] Erro no SecurityScanner: {err}")
        modules.append(
            _not_executed_module(
                "security",
                "Security Scanner",
                f"Erro inesperado: {err}",
                "SEC-ERR",
            )
        )

    # 4. Consolidação e Relatórios
    audit_end_dt = datetime.now()
    total_duration = round(time.monotonic() - audit_t0, 2)

    audit_report = AuditReport(
        run_id=run_id,
        mode=config.mode,
        started_at=audit_start_dt.isoformat(timespec="seconds"),
        finished_at=audit_end_dt.isoformat(timespec="seconds"),
        duration=total_duration,
        package_name=config.package_name,
        device_id=config.device_id,
        app_path=str(config.app_path),
        device_info=device_info,
        ui_results=ui_results,
        modules=modules,
    )
    audit_report.recommendations = build_recommendations(audit_report)

    report_engine = ReportEngine(config.reports_dir)
    html_path, json_path = report_engine.generate(audit_report, run_dir)

    print("\n" + "=" * 56)
    print("             AUDITORIA CONCLUIDA")
    print("=" * 56)
    print(f"Duracao total : {total_duration:.2f}s")
    print(f"Relatorio HTML: {html_path}")
    print(f"Exportacao JSON: {json_path}")

    if config.open_report:
        opened = open_html_report(html_path)
        print(
            "[OK] Relatorio aberto no navegador."
            if opened
            else "[INFO] Nao foi possivel abrir o navegador automaticamente."
        )

    return audit_report


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    args = parse_args(argv)
    config = AuditConfig(
        app_path=args.app_path,
        flutter_sdk=args.flutter_sdk,
        device_id=args.device,
        package_name=args.package,
        reports_dir=args.reports_dir,
        mode=args.mode,
        open_report=not args.no_open,
        skip_ui=args.skip_ui,
    )
    run_audit(config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
