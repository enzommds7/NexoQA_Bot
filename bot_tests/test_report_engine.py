"""Testes unitários para ReportEngine."""

import json
from pathlib import Path
import tempfile
import unittest

from engine.models import (
    AuditReport,
    CLASS_CONFIRMADA,
    CLASS_FALSO_POSITIVO,
    Finding,
    ModuleReport,
    SEVERITY_HIGH,
    SEVERITY_INFO,
)
from engine.report_engine import ReportEngine, create_run_dir
from engine.result import TestResult


class TestReportEngine(unittest.TestCase):
    def test_generates_html_json_and_preserves_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports_dir = Path(tmp) / "reports"
            engine = ReportEngine(reports_dir)

            run1_id, run1_dir = create_run_dir(reports_dir)
            img1 = run1_dir / "evidence" / "QA-001_pass.png"
            img1.write_bytes(b"\x89PNG\r\n\x1a\n")

            rep1 = AuditReport(
                run_id=run1_id,
                mode="quick",
                started_at="2026-11-29T14:00:00",
                finished_at="2026-11-29T14:00:10",
                duration=10.0,
                package_name="br.univali.nexofuture.nexo_future_app",
                device_id="emulator-5554",
                app_path="E:/dev/nexo-future-app",
                ui_results=[
                    TestResult("QA-001", "Login", "PASS", "Ok", 1.2, str(img1)),
                ],
                modules=[
                    ModuleReport(
                        module="security",
                        title="Security Scanner",
                        status="ATENCAO",
                        summary="1 confirmada, 1 falso positivo",
                        findings=[
                            Finding(
                                finding_id="SEC-1",
                                module="security",
                                title="Teste <script>alert(1)</script>",
                                description="Email vazado admin@example.com",
                                severity=SEVERITY_HIGH,
                                classification=CLASS_CONFIRMADA,
                                recommendation="Corrigir item",
                            ),
                            Finding(
                                finding_id="SEC-2",
                                module="security",
                                title="Chave pública Firebase",
                                description="Falso positivo",
                                severity=SEVERITY_INFO,
                                classification=CLASS_FALSO_POSITIVO,
                            ),
                        ],
                    )
                ],
            )
            html1, json1 = engine.generate(rep1, run1_dir)
            self.assertTrue(html1.is_file())
            self.assertTrue(json1.is_file())

            html_text = html1.read_text(encoding="utf-8")
            self.assertIn("Nexo QA Bot v1.0", html_text)
            self.assertNotIn("<script>alert(1)</script>", html_text)
            self.assertNotIn("admin@example.com", html_text)
            self.assertIn("openModal", html_text)
            self.assertIn("evidence/QA-001_pass.png", html_text)

            run2_id, run2_dir = create_run_dir(reports_dir)
            self.assertNotEqual(run1_dir, run2_dir)
            rep2 = AuditReport(
                run_id=run2_id,
                mode="full",
                started_at="2026-11-29T14:05:00",
                finished_at="2026-11-29T14:05:30",
                duration=30.0,
                package_name="br.univali.nexofuture.nexo_future_app",
                device_id="emulator-5554",
                app_path="E:/dev/nexo-future-app",
            )
            html2, _ = engine.generate(rep2, run2_dir)
            self.assertTrue(html1.is_file())
            self.assertTrue(html2.is_file())

            history = json.loads((reports_dir / "history.json").read_text(encoding="utf-8"))
            self.assertEqual(len(history), 2)


if __name__ == "__main__":
    unittest.main()
