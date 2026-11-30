"""Monitor de desempenho (memória e renderização) via ADB."""

from __future__ import annotations

import re
import subprocess
import time
from typing import Any

from engine.android import AndroidController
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


_TOTAL_MEM_RE = re.compile(
    r"^\s*TOTAL\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)",
    re.MULTILINE,
)
_SUMMARY_ITEM_RE = re.compile(
    r"^\s*(Java Heap|Native Heap|Code|Stack|Graphics|Private Other|System):\s*(\d+)",
    re.MULTILINE,
)
_TOTAL_FRAMES_RE = re.compile(r"Total frames rendered:\s*(\d+)")
_JANKY_FRAMES_RE = re.compile(
    r"Janky frames:\s*(\d+)\s*\(([\d.]+)%\)"
)
_PCT_RE = re.compile(r"(50th|90th|95th|99th)\s+percentile:\s*(\d+)ms")
_GPU_PCT_RE = re.compile(r"(50th|90th|95th|99th)\s+gpu percentile:\s*(\d+)ms")
_MISSED_VSYNC_RE = re.compile(r"Number Missed Vsync:\s*(\d+)")
_SLOW_UI_RE = re.compile(r"Number Slow UI thread:\s*(\d+)")
_SLOW_DRAW_RE = re.compile(r"Number Slow issue draw commands:\s*(\d+)")


def parse_meminfo(output: str) -> dict[str, Any]:
    """Extrai métricas de memória (em KB e MB) da saída de `dumpsys meminfo`."""
    data: dict[str, Any] = {
        "total_pss_kb": 0,
        "total_pss_mb": 0.0,
        "private_dirty_kb": 0,
        "total_rss_kb": 0,
        "summary_kb": {},
        "valid": False,
    }
    if not output:
        return data

    total_match = _TOTAL_MEM_RE.search(output)
    if total_match:
        pss_kb = int(total_match.group(1))
        data["total_pss_kb"] = pss_kb
        data["total_pss_mb"] = round(pss_kb / 1024.0, 2)
        data["private_dirty_kb"] = int(total_match.group(2))
        data["total_rss_kb"] = int(total_match.group(5))
        data["valid"] = True

    summary: dict[str, int] = {}
    for match in _SUMMARY_ITEM_RE.finditer(output):
        summary[match.group(1)] = int(match.group(2))
    if summary:
        data["summary_kb"] = summary
        if not data["valid"] and summary:
            approx_pss = sum(summary.values())
            data["total_pss_kb"] = approx_pss
            data["total_pss_mb"] = round(approx_pss / 1024.0, 2)
            data["valid"] = True

    return data


def parse_gfxinfo(output: str) -> dict[str, Any]:
    """Extrai métricas de renderização da saída de `dumpsys gfxinfo`."""
    data: dict[str, Any] = {
        "total_frames": 0,
        "janky_frames": 0,
        "janky_pct": 0.0,
        "p50_ms": 0,
        "p90_ms": 0,
        "p95_ms": 0,
        "p99_ms": 0,
        "gpu_p90_ms": 0,
        "missed_vsync": 0,
        "slow_ui_thread": 0,
        "slow_draw_commands": 0,
        "valid": False,
    }
    if not output:
        return data

    if m := _TOTAL_FRAMES_RE.search(output):
        data["total_frames"] = int(m.group(1))
        data["valid"] = True
    if m := _JANKY_FRAMES_RE.search(output):
        data["janky_frames"] = int(m.group(1))
        data["janky_pct"] = float(m.group(2))
        data["valid"] = True

    for m in _PCT_RE.finditer(output):
        key = f"p{m.group(1)[:-2]}_ms"
        data[key] = int(m.group(2))

    for m in _GPU_PCT_RE.finditer(output):
        if m.group(1) == "90th":
            data["gpu_p90_ms"] = int(m.group(2))

    if m := _MISSED_VSYNC_RE.search(output):
        data["missed_vsync"] = int(m.group(1))
    if m := _SLOW_UI_RE.search(output):
        data["slow_ui_thread"] = int(m.group(1))
    if m := _SLOW_DRAW_RE.search(output):
        data["slow_draw_commands"] = int(m.group(1))

    return data


def evaluate_samples(
    samples: list[dict[str, Any]],
    is_emulator: bool = True,
    is_debuggable: bool = True,
) -> ModuleReport:
    """Avalia amostras de memória e renderização considerando emulador e debug."""
    valid_mem = [s["meminfo"] for s in samples if s.get("meminfo", {}).get("valid")]
    valid_gfx = [s["gfxinfo"] for s in samples if s.get("gfxinfo", {}).get("valid")]

    if not valid_mem and not valid_gfx:
        return ModuleReport(
            module="performance",
            title="Performance Monitor",
            status="NAO_EXECUTADA",
            summary="Não foi possível coletar métricas de memória ou renderização do aplicativo.",
            findings=[
                Finding(
                    finding_id="PERF-000",
                    module="performance",
                    title="Coleta de desempenho indisponível",
                    description="dumpsys meminfo e gfxinfo não retornaram dados válidos para o processo.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Certifique-se de que o aplicativo está em execução durante os testes.",
                )
            ],
        )

    pss_values = [m["total_pss_mb"] for m in valid_mem]
    peak_pss = max(pss_values) if pss_values else 0.0
    avg_pss = round(sum(pss_values) / len(pss_values), 2) if pss_values else 0.0
    min_pss = min(pss_values) if pss_values else 0.0
    pss_growth_mb = round(pss_values[-1] - pss_values[0], 2) if len(pss_values) >= 2 else 0.0
    pss_growth_pct = (
        round((pss_growth_mb / pss_values[0]) * 100.0, 2)
        if len(pss_values) >= 2 and pss_values[0] > 0
        else 0.0
    )

    latest_gfx = valid_gfx[-1] if valid_gfx else {}
    jank_pct = latest_gfx.get("janky_pct", 0.0)
    p90_ms = latest_gfx.get("p90_ms", 0)
    p95_ms = latest_gfx.get("p95_ms", 0)
    total_frames = latest_gfx.get("total_frames", 0)
    janky_frames = latest_gfx.get("janky_frames", 0)

    findings: list[Finding] = []
    notes: list[str] = []

    if is_emulator or is_debuggable:
        env_parts = []
        if is_emulator:
            env_parts.append("emulador Android")
        if is_debuggable:
            env_parts.append("build debug/debuggable")
        env_label = " e ".join(env_parts)
        notes.append(
            f"Execução observada em {env_label}: métricas de frame/GPU e memória JIT/observatory "
            "sofrem sobrecarga artificial e não representam o desempenho final de produção (--release/--profile)."
        )

    # Avaliação de Memória
    if is_debuggable or is_emulator:
        if peak_pss > 650.0:
            findings.append(
                Finding(
                    finding_id="PERF-001",
                    module="performance",
                    title="Consumo de memória elevado mesmo para modo debug/emulador",
                    description=f"Pico de PSS atingiu {peak_pss:.1f} MB (média {avg_pss:.1f} MB).",
                    severity=SEVERITY_MEDIUM,
                    classification=CLASS_SUSPEITA,
                    evidence=f"PSS mínimo: {min_pss:.1f} MB | PSS máximo: {peak_pss:.1f} MB",
                    recommendation="Inspecionar imagens, caches em memória e ciclo de vida de controllers/streams no DevTools.",
                )
            )
        else:
            findings.append(
                Finding(
                    finding_id="PERF-001",
                    module="performance",
                    title="Consumo de memória dentro do esperado para emulador/debug",
                    description=(
                        f"Pico de memória PSS de {peak_pss:.1f} MB (média {avg_pss:.1f} MB), "
                        "compatível com Flutter em modo debug."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    evidence=f"Amostras: {len(valid_mem)} | Variação: {pss_growth_mb:+.1f} MB ({pss_growth_pct:+.1f}%)",
                    recommendation="Revalidar consumo de memória em build --profile em dispositivo físico.",
                )
            )
    else:
        if peak_pss > 450.0:
            findings.append(
                Finding(
                    finding_id="PERF-001",
                    module="performance",
                    title="Consumo elevado de memória RAM",
                    description=f"Pico de PSS atingiu {peak_pss:.1f} MB em dispositivo físico.",
                    severity=SEVERITY_HIGH,
                    classification=CLASS_CONFIRMADA,
                    evidence=f"PSS máximo: {peak_pss:.1f} MB | Média: {avg_pss:.1f} MB",
                    recommendation="Reduzir retenção de bitmaps/listas em memória e aplicar perfilamento com Flutter DevTools.",
                )
            )
        elif peak_pss > 250.0:
            findings.append(
                Finding(
                    finding_id="PERF-001",
                    module="performance",
                    title="Consumo moderado de memória RAM",
                    description=f"Pico de PSS atingiu {peak_pss:.1f} MB.",
                    severity=SEVERITY_MEDIUM,
                    classification=CLASS_SUSPEITA,
                    evidence=f"PSS máximo: {peak_pss:.1f} MB | Média: {avg_pss:.1f} MB",
                    recommendation="Monitorar alocação durante rolagens longas e navegação contínua.",
                )
            )
        else:
            findings.append(
                Finding(
                    finding_id="PERF-001",
                    module="performance",
                    title="Consumo de memória saudável",
                    description=f"Pico de PSS de {peak_pss:.1f} MB (média {avg_pss:.1f} MB).",
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Manter monitoramento periódico.",
                )
            )

    if pss_growth_mb > 80.0 and pss_growth_pct > 35.0:
        findings.append(
            Finding(
                finding_id="PERF-002",
                module="performance",
                title="Crescimento acentuado de memória durante a sessão",
                description=(
                    f"Memória cresceu {pss_growth_mb:.1f} MB ({pss_growth_pct:.1f}%) "
                    "entre a amostra inicial e a final."
                ),
                severity=SEVERITY_MEDIUM,
                classification=CLASS_SUSPEITA,
                evidence=f"Inicial: {pss_values[0]:.1f} MB -> Final: {pss_values[-1]:.1f} MB",
                recommendation="Verificar descarte de ChangeNotifiers, TextEditingControllers e listeners Firestore.",
            )
        )

    # Avaliação de Renderização (Jank / Percentis)
    if valid_gfx and total_frames > 0:
        if is_emulator or is_debuggable:
            if jank_pct > 20.0 or p90_ms > 32:
                findings.append(
                    Finding(
                        finding_id="PERF-003",
                        module="performance",
                        title="Jank elevado observado em ambiente de emulador/debug (não conclusivo)",
                        description=(
                            f"{janky_frames}/{total_frames} frames com atraso ({jank_pct:.2f}%), "
                            f"p90={p90_ms}ms, p95={p95_ms}ms. Em emulador x86_64 com renderização virtualizada "
                            "e build debug, esse índice é fortemente influenciado pelo ambiente."
                        ),
                        severity=SEVERITY_LOW,
                        classification=CLASS_SUSPEITA,
                        evidence=(
                            f"p50={latest_gfx.get('p50_ms', 0)}ms | p90={p90_ms}ms | "
                            f"p95={p95_ms}ms | GPU p90={latest_gfx.get('gpu_p90_ms', 0)}ms"
                        ),
                        recommendation=(
                            "Executar `flutter run --profile` em aparelho físico Android antes de "
                            "concluir existência de gargalo real de UI."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="PERF-003",
                        module="performance",
                        title="Renderização dentro da tolerância em emulador/debug",
                        description=f"Jank={jank_pct:.2f}% ({janky_frames}/{total_frames}), p90={p90_ms}ms.",
                        severity=SEVERITY_INFO,
                        classification=CLASS_APROVADA,
                        recommendation="Validar também em build --profile em dispositivo real.",
                    )
                )
        else:
            if jank_pct > 25.0 or p90_ms > 40:
                findings.append(
                    Finding(
                        finding_id="PERF-003",
                        module="performance",
                        title="Taxa elevada de frames com jank em dispositivo físico",
                        description=f"{janky_frames}/{total_frames} frames ({jank_pct:.2f}%), p90={p90_ms}ms.",
                        severity=SEVERITY_HIGH,
                        classification=CLASS_CONFIRMADA,
                        evidence=f"Slow UI thread: {latest_gfx.get('slow_ui_thread', 0)} | Slow draw: {latest_gfx.get('slow_draw_commands', 0)}",
                        recommendation="Perfilar rebuilds de widgets e operações no thread de UI com DevTools.",
                    )
                )
            elif jank_pct > 10.0 or p90_ms > 24:
                findings.append(
                    Finding(
                        finding_id="PERF-003",
                        module="performance",
                        title="Jank moderado detectado",
                        description=f"{janky_frames}/{total_frames} frames ({jank_pct:.2f}%), p90={p90_ms}ms.",
                        severity=SEVERITY_MEDIUM,
                        classification=CLASS_SUSPEITA,
                        recommendation="Otimizar listas e widgets reconstruídos durante rolagem/busca.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="PERF-003",
                        module="performance",
                        title="Renderização fluida",
                        description=f"Jank={jank_pct:.2f}%, p90={p90_ms}ms.",
                        severity=SEVERITY_INFO,
                        classification=CLASS_APROVADA,
                        recommendation="Manter boas práticas de renderização.",
                    )
                )

    has_confirmed_high = any(
        f.severity in {SEVERITY_HIGH} and f.classification == CLASS_CONFIRMADA
        for f in findings
    )
    has_attention = any(
        f.severity in {SEVERITY_MEDIUM, SEVERITY_LOW}
        and f.classification in {CLASS_CONFIRMADA, CLASS_SUSPEITA}
        for f in findings
    )
    status = "FALHA" if has_confirmed_high else ("ATENCAO" if has_attention else "OK")

    summary = (
        f"PSS médio: {avg_pss:.1f} MB (pico {peak_pss:.1f} MB) | "
        f"Frames: {total_frames} | Jank: {jank_pct:.2f}% | p90: {p90_ms}ms | "
        f"Modo: {'Emulador/Debug' if (is_emulator or is_debuggable) else 'Dispositivo/Release'}"
    )

    return ModuleReport(
        module="performance",
        title="Performance Monitor",
        status=status,
        summary=summary,
        findings=findings,
        metrics={
            "is_emulator": is_emulator,
            "is_debuggable": is_debuggable,
            "samples_count": len(samples),
            "peak_pss_mb": peak_pss,
            "avg_pss_mb": avg_pss,
            "min_pss_mb": min_pss,
            "pss_growth_mb": pss_growth_mb,
            "pss_growth_pct": pss_growth_pct,
            "total_frames": total_frames,
            "janky_frames": janky_frames,
            "janky_pct": jank_pct,
            "p50_ms": latest_gfx.get("p50_ms", 0),
            "p90_ms": p90_ms,
            "p95_ms": p95_ms,
            "p99_ms": latest_gfx.get("p99_ms", 0),
            "gpu_p90_ms": latest_gfx.get("gpu_p90_ms", 0),
            "samples": samples,
        },
        notes=notes,
    )


class PerformanceMonitor:
    """Coleta snapshots de memória e renderização via ADB durante a auditoria."""

    def __init__(self, android: AndroidController, package_name: str):
        self.android = android
        self.package_name = package_name
        self.samples: list[dict[str, Any]] = []

    def reset_gfxinfo(self) -> None:
        """Reinicia contadores de gfxinfo antes da suíte de testes UI."""
        try:
            self.android.execute_raw(
                "shell", "dumpsys", "gfxinfo", self.package_name, "reset", timeout=10
            )
        except (subprocess.SubprocessError, OSError):
            pass

    def take_sample(self, label: str) -> dict[str, Any]:
        """Captura uma amostra pontual de meminfo e gfxinfo."""
        mem_out = ""
        gfx_out = ""
        try:
            mem_proc = self.android.execute_raw(
                "shell", "dumpsys", "meminfo", self.package_name, timeout=15
            )
            mem_out = mem_proc.stdout or ""
        except (subprocess.SubprocessError, OSError):
            pass

        try:
            gfx_proc = self.android.execute_raw(
                "shell", "dumpsys", "gfxinfo", self.package_name, timeout=15
            )
            gfx_out = gfx_proc.stdout or ""
        except (subprocess.SubprocessError, OSError):
            pass

        sample = {
            "label": label,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "meminfo": parse_meminfo(mem_out),
            "gfxinfo": parse_gfxinfo(gfx_out),
        }
        self.samples.append(sample)
        return sample

    def analyze(self) -> ModuleReport:
        """Consolida e avalia as amostras coletadas."""
        t0 = time.monotonic()
        device_info = self.android.get_device_info()
        report = evaluate_samples(
            self.samples,
            is_emulator=bool(device_info.get("is_emulator", True)),
            is_debuggable=bool(device_info.get("is_debuggable", True)),
        )
        report.duration = round(time.monotonic() - t0, 2)
        return report
