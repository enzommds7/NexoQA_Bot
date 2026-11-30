"""Testes unitários para LogcatAnalyzer."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from engine.logcat_analyzer import LogcatAnalyzer
from engine.models import CLASS_APROVADA, CLASS_CONFIRMADA, SEVERITY_CRITICAL, SEVERITY_HIGH


class TestLogcatAnalyzer(unittest.TestCase):
    def test_filters_os_noise_and_detects_app_crash_and_flutter_exception(self) -> None:
        pkg = "br.univali.nexofuture.nexo_future_app"
        lines = [
            f"11-29 14:10:00.100   600   600 I ActivityManager: Start proc 4242:{pkg}/u0a190 for activity",
            "11-29 14:10:00.200  1111  1111 E EGL_emulation: tid 1111: eglSurfaceAttrib(1234): error",
            "11-29 14:10:00.300  4242  4242 E HostConnection: Failed to query host connection",
            "11-29 14:10:01.100  4242  4260 E flutter : [ERROR:flutter/runtime/dart_vm_initializer.cc(41)] Unhandled Exception: StateError: Bad state for user test@example.com",
            "11-29 14:10:02.100  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main",
            f"11-29 14:10:02.101  4242  4242 E AndroidRuntime: Process: {pkg}, PID: 4242",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            analyzer = LogcatAnalyzer(MagicMock(), pkg, output_dir=Path(tmp))
            report = analyzer.analyze_lines(lines)

            self.assertEqual(report.status, "FALHA")
            self.assertEqual(report.metrics["crashes"], 1)
            self.assertEqual(report.metrics["flutter_exceptions"], 1)
            self.assertGreaterEqual(report.metrics["os_emulator_noise_filtered"], 2)

            severities = {f.severity for f in report.findings}
            self.assertIn(SEVERITY_CRITICAL, severities)
            self.assertIn(SEVERITY_HIGH, severities)
            self.assertTrue(all(f.classification == CLASS_CONFIRMADA for f in report.findings))

            # Verifica sanitização de email no arquivo gerado e nos achados
            log_file = Path(report.metrics["sanitized_log_file"])
            self.assertTrue(log_file.is_file())
            content = log_file.read_text(encoding="utf-8")
            self.assertNotIn("test@example.com", content)
            self.assertIn("[EMAIL_REMOVIDO]", content)

    def test_clean_session_returns_ok(self) -> None:
        pkg = "br.univali.nexofuture.nexo_future_app"
        lines = [
            "11-29 14:10:00.100  4242  4242 I flutter : App started successfully",
            "11-29 14:10:00.200   500   500 E SurfaceFlinger: emulator frame warning",
        ]
        analyzer = LogcatAnalyzer(MagicMock(), pkg)
        report = analyzer.analyze_lines(lines, known_pids={4242})
        self.assertEqual(report.status, "OK")
        self.assertEqual(report.findings[0].classification, CLASS_APROVADA)


if __name__ == "__main__":
    unittest.main()
