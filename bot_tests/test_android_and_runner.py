"""Testes unitários para AndroidController (foco, cache e evidências) e TestRunner."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from engine.android import AndroidController
from engine.result import TestResult
from engine.runner import TestRunner


class _FakeAndroid(AndroidController):
    def __init__(self, evidence_dir: Path):
        super().__init__(
            device_id="emulator-5554",
            package_name="br.univali.nexofuture.nexo_future_app",
            evidence_dir=evidence_dir,
        )
        self.foreground_ok = True
        self.dump_calls = 0

    def get_foreground_package(self, force_refresh: bool = False) -> str | None:
        return self.package_name if self.foreground_ok else "com.android.launcher3"

    def ensure_app_foreground(self, max_attempts: int = 2) -> bool:
        return self.foreground_ok

    def dump_ui(self) -> str:
        self.dump_calls += 1
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<hierarchy rotation="0">'
            '<node text="Vagas" content-desc="" class="android.view.View" '
            'clickable="true" selected="false" checked="false" enabled="true" '
            'bounds="[0,0][100,100]" password="false" />'
            "</hierarchy>"
        )


class TestAndroidAndRunner(unittest.TestCase):
    def test_elements_cache_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = _FakeAndroid(Path(tmp))
            first = ctrl.get_elements()
            second = ctrl.get_elements()
            self.assertEqual(len(first), 1)
            self.assertEqual(len(second), 1)
            self.assertEqual(ctrl.dump_calls, 1)

            with patch.object(ctrl, "execute", return_value=""):
                ctrl.tap(50, 50)
            ctrl.get_elements()
            self.assertEqual(ctrl.dump_calls, 2)

    def test_unique_evidence_path_does_not_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = _FakeAndroid(Path(tmp))
            p1 = ctrl._unique_evidence_path("QA-001_pass.png")
            p1.write_bytes(b"img1")
            p2 = ctrl._unique_evidence_path("QA-001_pass.png")
            self.assertNotEqual(p1, p2)
            self.assertEqual(p2.name, "QA-001_pass_2.png")

    def test_foreground_parsing_from_dumpsys_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = AndroidController(evidence_dir=Path(tmp))
            fake_proc = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout="  mCurrentFocus=Window{abc u0 br.univali.nexofuture.nexo_future_app/br.univali.nexofuture.nexo_future_app.MainActivity}\n",
                stderr="",
            )
            with patch.object(ctrl, "execute_raw", return_value=fake_proc):
                self.assertTrue(ctrl.is_app_in_foreground(force_refresh=True))

    def test_runner_marks_inconclusive_when_not_in_foreground(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = _FakeAndroid(Path(tmp))
            ctrl.foreground_ok = False
            runner = TestRunner(ctrl)

            def sample_test(_android: AndroidController) -> TestResult:
                return TestResult("QA-X", "Teste", "PASS", "ok", 0.1, "")

            runner.add_test(sample_test)
            results = runner.run()
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, "INCONCLUSIVO")
            self.assertIn("primeiro plano", results[0].description)


if __name__ == "__main__":
    unittest.main()
