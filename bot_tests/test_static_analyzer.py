"""Testes unitários para StaticAnalyzer."""

import json
import unittest

from engine.models import CLASS_APROVADA, SEVERITY_INFO
from engine.static_analyzer import (
    StaticAnalyzer,
    parse_analyze_output,
    parse_flutter_test_machine,
    parse_lcov,
)


class TestStaticAnalyzer(unittest.TestCase):
    def test_parse_analyze_output_separates_levels_and_deprecated(self) -> None:
        sample = "\n".join(
            [
                "   error - Undefined name 'x' - lib/a.dart:10:5 - undefined_identifier",
                "   warning • Unused import 'dart:io' • lib/b.dart:1:8 • unused_import",
                "   info - 'package:flutter/material.dart' is deprecated - lib/main.dart:2:1 - deprecated_member_use",
                "   info - Prefer const constructors - lib/c.dart:5:12 - prefer_const_constructors",
            ]
        )
        parsed = parse_analyze_output(sample)
        self.assertEqual(parsed["counts"]["errors"], 1)
        self.assertEqual(parsed["counts"]["warnings"], 1)
        self.assertEqual(parsed["counts"]["infos"], 2)
        self.assertEqual(parsed["counts"]["deprecated_apis"], 1)

    def test_parse_flutter_test_machine_and_lcov(self) -> None:
        events = [
            {"type": "testStart", "test": {"id": 1, "name": "loading test/a_test.dart"}},
            {"type": "testDone", "testID": 1, "result": "success", "hidden": True, "skipped": False},
            {"type": "testStart", "test": {"id": 2, "name": "valida cadastro"}},
            {"type": "testDone", "testID": 2, "result": "success", "hidden": False, "skipped": False},
            {"type": "testStart", "test": {"id": 3, "name": "valida erro"}},
            {"type": "error", "testID": 3, "error": "Expected true"},
            {"type": "testDone", "testID": 3, "result": "failure", "hidden": False, "skipped": False},
            {"type": "done", "success": False},
        ]
        ndjson = "\n".join(json.dumps(e) for e in events)
        res = parse_flutter_test_machine(ndjson)
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["passed"], 1)
        self.assertEqual(res["failed"], 1)
        self.assertEqual(res["failed_tests"][0]["name"], "valida erro")

        lcov = "\n".join(
            [
                "SF:lib/a.dart",
                "LF:10",
                "LH:8",
                "end_of_record",
                "SF:lib/b.dart",
                "LF:10",
                "LH:2",
                "end_of_record",
            ]
        )
        cov = parse_lcov(lcov)
        self.assertEqual(cov["files_count"], 2)
        self.assertEqual(cov["lines_found"], 20)
        self.assertEqual(cov["lines_hit"], 10)
        self.assertAlmostEqual(cov["coverage_pct"], 50.0, places=2)
        self.assertEqual(cov["lowest_files"][0]["file"], "lib/b.dart")

    def test_deprecated_apis_not_treated_as_vulnerabilities(self) -> None:
        from unittest.mock import patch
        import subprocess
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            analyzer = StaticAnalyzer(Path(tmp), flutter_cmd="flutter")
            fake_proc = subprocess.CompletedProcess(
                args=[],
                returncode=1,
                stdout="   info - 'foo' is deprecated - lib/main.dart:1:1 - deprecated_member_use\n",
                stderr="",
            )
            with patch("subprocess.run", return_value=fake_proc):
                report = analyzer.run(include_tests=False)

            self.assertEqual(report.status, "OK")
            dep_finding = [f for f in report.findings if f.finding_id == "STAT-003"][0]
            self.assertEqual(dep_finding.severity, SEVERITY_INFO)
            self.assertEqual(dep_finding.classification, CLASS_APROVADA)


if __name__ == "__main__":
    unittest.main()
