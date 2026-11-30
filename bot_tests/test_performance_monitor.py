"""Testes unitários para PerformanceMonitor."""

import unittest

from engine.models import CLASS_APROVADA, CLASS_CONFIRMADA, CLASS_SUSPEITA, SEVERITY_HIGH, SEVERITY_LOW
from engine.performance_monitor import evaluate_samples, parse_gfxinfo, parse_meminfo


SAMPLE_MEMINFO = """
** MEMINFO in pid 3577 [br.univali.nexofuture.nexo_future_app] **
        TOTAL   323977   220012    76632        0   491712   127244    60312    62366

 App Summary
                       Pss(KB)                        Rss(KB)
           Java Heap:    12460                          36576
         Native Heap:    46708                          50500
"""

SAMPLE_GFXINFO = """
Total frames rendered: 1160
Janky frames: 1120 (96.55%)
50th percentile: 89ms
90th percentile: 150ms
95th percentile: 200ms
99th percentile: 300ms
Number Missed Vsync: 595
Number Slow UI thread: 700
Number Slow issue draw commands: 1058
50th gpu percentile: 4950ms
90th gpu percentile: 4950ms
"""


class TestPerformanceMonitor(unittest.TestCase):
    def test_parse_meminfo_and_gfxinfo(self) -> None:
        mem = parse_meminfo(SAMPLE_MEMINFO)
        self.assertTrue(mem["valid"])
        self.assertEqual(mem["total_pss_kb"], 323977)
        self.assertAlmostEqual(mem["total_pss_mb"], 316.38, places=2)

        gfx = parse_gfxinfo(SAMPLE_GFXINFO)
        self.assertTrue(gfx["valid"])
        self.assertEqual(gfx["total_frames"], 1160)
        self.assertEqual(gfx["janky_frames"], 1120)
        self.assertAlmostEqual(gfx["janky_pct"], 96.55, places=2)
        self.assertEqual(gfx["p90_ms"], 150)
        self.assertEqual(gfx["gpu_p90_ms"], 4950)

    def test_emulator_debug_contextualizes_jank_without_false_critical(self) -> None:
        samples = [
            {
                "label": "baseline",
                "meminfo": parse_meminfo(SAMPLE_MEMINFO),
                "gfxinfo": parse_gfxinfo(SAMPLE_GFXINFO),
            }
        ]
        report = evaluate_samples(samples, is_emulator=True, is_debuggable=True)
        self.assertEqual(report.status, "ATENCAO")
        self.assertTrue(
            all(f.severity != SEVERITY_HIGH for f in report.findings)
        )
        jank_finding = [f for f in report.findings if f.finding_id == "PERF-003"][0]
        self.assertEqual(jank_finding.severity, SEVERITY_LOW)
        self.assertEqual(jank_finding.classification, CLASS_SUSPEITA)
        self.assertTrue(any("emulador" in n.lower() for n in report.notes))

    def test_physical_release_flags_high_jank(self) -> None:
        samples = [
            {
                "label": "final",
                "meminfo": {"valid": True, "total_pss_mb": 180.0},
                "gfxinfo": {
                    "valid": True,
                    "total_frames": 300,
                    "janky_frames": 150,
                    "janky_pct": 50.0,
                    "p90_ms": 60,
                    "p95_ms": 90,
                },
            }
        ]
        report = evaluate_samples(samples, is_emulator=False, is_debuggable=False)
        self.assertEqual(report.status, "FALHA")
        jank_finding = [f for f in report.findings if f.finding_id == "PERF-003"][0]
        self.assertEqual(jank_finding.classification, CLASS_CONFIRMADA)
        self.assertEqual(jank_finding.severity, SEVERITY_HIGH)
        mem_finding = [f for f in report.findings if f.finding_id == "PERF-001"][0]
        self.assertEqual(mem_finding.classification, CLASS_APROVADA)


if __name__ == "__main__":
    unittest.main()
