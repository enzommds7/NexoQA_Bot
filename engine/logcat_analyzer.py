"""Analisador de logs do Android (Logcat) focado no aplicativo auditado."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import time

from engine.android import AndroidController
from engine.models import (
    CLASS_APROVADA,
    CLASS_CONFIRMADA,
    CLASS_NAO_EXECUTADA,
    CLASS_SUSPEITA,
    Finding,
    ModuleReport,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_MEDIUM,
)
from engine.sanitizer import sanitize_text


_THREADTIME_RE = re.compile(
    r"^(?P<ts>\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+"
    r"(?P<level>[VDIWEFA])\s+"
    r"(?P<tag>[^:]+?)\s*:\s*(?P<msg>.*)$"
)
_START_PROC_RE = re.compile(r"Start proc\s+(\d+):([A-Za-z0-9_.]+)/")
_PROC_PID_RE = re.compile(r"Process:\s*([A-Za-z0-9_.]+),\s*PID:\s*(\d+)")
_PID_BRACKET_RE = re.compile(r"pid\s+(\d+)\s+\[([A-Za-z0-9_.]+)\]")

_OS_EMULATOR_NOISE_TAGS = {
    "egl_emulation",
    "hostconnection",
    "goldfish",
    "ranchu",
    "gralloc",
    "gralloc4",
    "qdgralloc",
    "hwcomposer",
    "surfaceflinger",
    "emulatedcamera",
    "audioflinger",
    "libegl",
    "openglrenderer",
    "gmsclient",
    "googleplayservicesutil",
    "dynamitemodule",
    "providerinstaller",
    "imetracker",
    "inputmethodmanager",
    "insetsController".lower(),
    "profileinstaller",
    "windowmanager",
    "connectivityservice",
    "wifiservice",
    "binder",
    "choreographer",
    "vulkan",
    "ashmem",
    "art",
    "dalvikvm",
    "zygote",
    "selinux",
    "auditd",
}

_NOISE_MESSAGE_PATTERNS = (
    re.compile(r"(?i)egl_emulation|app_time_stats|hostconnection|goldfish|ranchu"),
    re.compile(r"(?i)Davey!\s+duration="),
    re.compile(r"(?i)Skipped\s+\d+\s+frames!\s+The application may be doing too much work"),
    re.compile(r"(?i)Failed to verify\s+.*?libGLES"),
    re.compile(r"(?i)Google Play services out of date|DynamiteModule"),
)


@dataclass
class LogEntry:
    """Linha estruturada do logcat em formato threadtime."""

    timestamp: str
    pid: int
    tid: int
    level: str
    tag: str
    message: str
    raw: str


def parse_logcat_line(line: str) -> LogEntry | None:
    """Faz parsing de uma linha no formato `logcat -v threadtime`."""
    match = _THREADTIME_RE.match(line.rstrip("\r\n"))
    if not match:
        return None
    return LogEntry(
        timestamp=match.group("ts"),
        pid=int(match.group("pid")),
        tid=int(match.group("tid")),
        level=match.group("level"),
        tag=match.group("tag").strip(),
        message=match.group("msg"),
        raw=line.rstrip("\r\n"),
    )


def _is_os_or_emulator_noise(entry: LogEntry, package_name: str) -> bool:
    tag_lower = entry.tag.lower()
    if any(noise in tag_lower for noise in _OS_EMULATOR_NOISE_TAGS):
        # Mantém exceções explícitas caso mencionem o package em contexto fatal
        if "fatal" not in entry.message.lower() and package_name not in entry.message:
            return True
    for pattern in _NOISE_MESSAGE_PATTERNS:
        if pattern.search(entry.message):
            return True
    return False


class LogcatAnalyzer:
    """Captura e analisa logs do aplicativo durante a execução da auditoria."""

    def __init__(
        self,
        android: AndroidController,
        package_name: str,
        output_dir: Path | None = None,
    ):
        self.android = android
        self.package_name = package_name
        self.output_dir = Path(output_dir) if output_dir else None
        self.known_pids: set[int] = set()
        self._started: bool = False
        self._start_time: float = 0.0

    def start(self) -> bool:
        """Registra PID atual e limpa o buffer do logcat para isolar a sessão."""
        self._start_time = time.monotonic()
        pid = self.android.get_app_pid()
        if pid is not None:
            self.known_pids.add(pid)
        try:
            self.android.execute_raw("logcat", "-c", timeout=10, check=False)
            self._started = True
            return True
        except (subprocess.SubprocessError, OSError):
            self._started = False
            return False

    def stop_and_analyze(self) -> ModuleReport:
        """Coleta o logcat da sessão e classifica crashes, ANRs e exceções."""
        t0 = time.monotonic()
        pid = self.android.get_app_pid()
        if pid is not None:
            self.known_pids.add(pid)

        try:
            proc = self.android.execute_raw(
                "logcat", "-d", "-v", "threadtime", timeout=20, check=False
            )
            raw_output = proc.stdout or ""
            if proc.returncode != 0 and not raw_output.strip():
                return ModuleReport(
                    module="logcat",
                    title="Logcat Analyzer",
                    status="NAO_EXECUTADA",
                    summary="Falha ao coletar buffer do logcat via ADB.",
                    duration=round(time.monotonic() - t0, 2),
                    findings=[
                        Finding(
                            finding_id="LOG-000",
                            module="logcat",
                            title="Coleta de logcat indisponível",
                            description=f"ADB retornou código {proc.returncode}: {proc.stderr.strip()}",
                            severity=SEVERITY_INFO,
                            classification=CLASS_NAO_EXECUTADA,
                            recommendation="Verifique a conexão ADB com o dispositivo/emulador.",
                        )
                    ],
                )
        except (subprocess.SubprocessError, OSError) as error:
            return ModuleReport(
                module="logcat",
                title="Logcat Analyzer",
                status="NAO_EXECUTADA",
                summary=f"Erro ao acessar logcat: {error}",
                duration=round(time.monotonic() - t0, 2),
                findings=[
                    Finding(
                        finding_id="LOG-000",
                        module="logcat",
                        title="Erro na captura de logcat",
                        description=str(error),
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        recommendation="Confirme se o emulador está ativo durante a auditoria.",
                    )
                ],
            )

        lines = raw_output.splitlines()
        report = self.analyze_lines(lines, set(self.known_pids))
        report.duration = round(time.monotonic() - t0, 2)
        return report

    def analyze_lines(
        self, lines: list[str], known_pids: set[int] | None = None
    ) -> ModuleReport:
        """Analisa linhas em formato threadtime de forma pura e determinística."""
        pids = set(known_pids or set())
        parsed_entries: list[LogEntry] = []

        # Primeira passagem: descobrir todos os PIDs pertencentes ao package alvo
        for line in lines:
            entry = parse_logcat_line(line)
            if entry is None:
                continue
            parsed_entries.append(entry)

            m_start = _START_PROC_RE.search(entry.message)
            if m_start and m_start.group(2) == self.package_name:
                pids.add(int(m_start.group(1)))

            m_proc = _PROC_PID_RE.search(entry.message)
            if m_proc and m_proc.group(1) == self.package_name:
                pids.add(int(m_proc.group(2)))

            m_brk = _PID_BRACKET_RE.search(entry.message)
            if m_brk and m_brk.group(2) == self.package_name:
                pids.add(int(m_brk.group(1)))

        app_lines_sanitized: list[str] = []
        os_noise_filtered = 0
        crashes = 0
        anrs = 0
        flutter_exceptions = 0
        app_errors = 0

        findings: list[Finding] = []
        seen_signatures: set[str] = set()
        finding_counter = 1
        active_block_by_pid: dict[int, int] = {}

        def add_unique_finding(
            category: str,
            title: str,
            description: str,
            severity: str,
            classification: str,
            evidence_line: str,
            recommendation: str,
            signature: str,
        ) -> None:
            nonlocal finding_counter
            if signature in seen_signatures:
                return
            seen_signatures.add(signature)
            findings.append(
                Finding(
                    finding_id=f"LOG-{finding_counter:03d}",
                    module="logcat",
                    title=title,
                    description=description,
                    severity=severity,
                    classification=classification,
                    evidence=sanitize_text(evidence_line),
                    recommendation=recommendation,
                    metadata={"category": category},
                )
            )
            finding_counter += 1

        for idx, entry in enumerate(parsed_entries):
            mentions_pkg = self.package_name in entry.message or self.package_name in entry.tag
            belongs_to_app = entry.pid in pids or mentions_pkg

            if not belongs_to_app:
                if entry.level in {"E", "F", "A"} or _is_os_or_emulator_noise(
                    entry, self.package_name
                ):
                    os_noise_filtered += 1
                continue

            if _is_os_or_emulator_noise(entry, self.package_name):
                os_noise_filtered += 1
                continue

            sanitized_raw = sanitize_text(entry.raw)
            app_lines_sanitized.append(sanitized_raw)

            msg_lower = entry.message.lower()
            tag_lower = entry.tag.lower()

            # 1. ANRs
            if "anr in " in msg_lower and (self.package_name in entry.message or entry.pid in pids):
                anrs += 1
                active_block_by_pid[entry.pid] = idx + 15
                context_snippet = "\n".join(
                    e.raw for e in parsed_entries[idx : min(idx + 5, len(parsed_entries))]
                )
                add_unique_finding(
                    category="anr",
                    title="ANR detectado no processo do aplicativo",
                    description=(
                        f"O sistema reportou Application Not Responding (ANR) para {self.package_name}."
                    ),
                    severity=SEVERITY_CRITICAL,
                    classification=CLASS_CONFIRMADA,
                    evidence_line=context_snippet,
                    recommendation=(
                        "Investigar bloqueios na thread principal (UI/Main) e mover operações síncronas "
                        "ou I/O pesado para isolates/operações assíncronas."
                    ),
                    signature=f"anr:{entry.message[:80]}",
                )
                continue

            # 2. Crashes (Java FATAL EXCEPTION ou Native Fatal signal)
            is_fatal_java = "fatal exception" in msg_lower and (
                entry.pid in pids or self.package_name in entry.message
            )
            is_fatal_native = (
                "fatal signal" in msg_lower or "sigsegv" in msg_lower or "sigabrt" in msg_lower
            ) and (entry.pid in pids or self.package_name in entry.message)

            if is_fatal_java or is_fatal_native:
                # Confirma se o bloco seguinte pertence ao app quando veio via AndroidRuntime
                context_block = [
                    e.raw
                    for e in parsed_entries[idx : min(idx + 8, len(parsed_entries))]
                    if e.pid == entry.pid or self.package_name in e.message
                ]
                crashes += 1
                active_block_by_pid[entry.pid] = idx + 25
                add_unique_finding(
                    category="crash",
                    title="Crash fatal detectado durante a auditoria",
                    description=(
                        f"Encerramento inesperado registrado no processo do aplicativo (PID {entry.pid})."
                    ),
                    severity=SEVERITY_CRITICAL,
                    classification=CLASS_CONFIRMADA,
                    evidence_line="\n".join(context_block) or entry.raw,
                    recommendation=(
                        "Corrigir a exceção não tratada indicada no stacktrace e adicionar tratamento "
                        "defensivo antes de liberar nova build."
                    ),
                    signature=f"crash:{entry.tag}:{entry.message[:80]}",
                )
                continue

            # 3. Exceções Flutter
            is_flutter_exc = (
                "exception caught by" in msg_lower
                or "unhandled exception" in msg_lower
                or "renderflex overflowed" in msg_lower
                or "platformexception(" in msg_lower
                or (
                    "flutter" in tag_lower
                    and any(
                        token in entry.message
                        for token in (
                            "StateError",
                            "RangeError",
                            "NoSuchMethodError",
                            "AssertionError",
                            "FormatException",
                            "FirebaseException",
                        )
                    )
                )
            )
            if is_flutter_exc:
                flutter_exceptions += 1
                active_block_by_pid[entry.pid] = idx + 20
                context_block = [
                    e.raw
                    for e in parsed_entries[idx : min(idx + 6, len(parsed_entries))]
                    if e.pid == entry.pid
                ]
                add_unique_finding(
                    category="flutter_exception",
                    title="Exceção Flutter capturada no runtime",
                    description=(
                        f"Exceção no runtime Dart/Flutter durante o fluxo automatizado ({entry.tag})."
                    ),
                    severity=SEVERITY_HIGH,
                    classification=CLASS_CONFIRMADA,
                    evidence_line="\n".join(context_block) or entry.raw,
                    recommendation=(
                        "Tratar a exceção no código Dart/Flutter, validar estados nulos/assíncronos "
                        "e cobrir o cenário com teste de widget ou unidade."
                    ),
                    signature=f"flutter:{entry.message[:90]}",
                )
                continue

            # Ignora continuação de stacktrace de um crash/exceção recém-registrado
            block_until = active_block_by_pid.get(entry.pid, -1)
            if idx <= block_until and (
                entry.tag == "AndroidRuntime"
                or entry.message.lstrip().startswith(
                    ("Process:", "at ", "Caused by:", "#", "package:", "dart:")
                )
            ):
                continue

            # 4. Outros erros relevantes do aplicativo (E/F no PID do app)
            if entry.pid in pids and entry.level in {"E", "F", "A"}:
                app_errors += 1
                add_unique_finding(
                    category="app_error",
                    title=f"Erro registrado no processo do app ({entry.tag})",
                    description="Mensagem de nível Error/Fatal emitida pelo processo do aplicativo.",
                    severity=SEVERITY_MEDIUM,
                    classification=CLASS_SUSPEITA,
                    evidence_line=entry.raw,
                    recommendation=(
                        "Avaliar se o erro decorre de rede/emulador ou falha tratável no cliente "
                        "e garantir fallback amigável ao usuário."
                    ),
                    signature=f"err:{entry.tag}:{entry.message[:70]}",
                )

        log_file_path = ""
        if self.output_dir is not None:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.output_dir / "logcat_app.txt"
            log_path.write_text("\n".join(app_lines_sanitized), encoding="utf-8")
            log_file_path = str(log_path)

        if crashes > 0 or anrs > 0:
            status = "FALHA"
        elif flutter_exceptions > 0 or app_errors > 0:
            status = "ATENCAO"
        else:
            status = "OK"

        if not findings:
            findings.append(
                Finding(
                    finding_id="LOG-OK",
                    module="logcat",
                    title="Nenhum crash, ANR ou exceção Flutter detectada",
                    description=(
                        f"Foram analisadas {len(app_lines_sanitized)} linhas do aplicativo "
                        f"e filtrados {os_noise_filtered} ruídos de sistema/emulador."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Manter monitoramento de logs em builds de homologação.",
                )
            )

        summary = (
            f"Linhas do app: {len(app_lines_sanitized)} | Crashes: {crashes} | ANRs: {anrs} | "
            f"Exceções Flutter: {flutter_exceptions} | Erros app: {app_errors} | "
            f"Ruído OS/emulador filtrado: {os_noise_filtered}"
        )

        return ModuleReport(
            module="logcat",
            title="Logcat Analyzer",
            status=status,
            summary=summary,
            findings=findings,
            metrics={
                "total_lines_read": len(parsed_entries),
                "app_pids": sorted(pids),
                "app_lines": len(app_lines_sanitized),
                "crashes": crashes,
                "anrs": anrs,
                "flutter_exceptions": flutter_exceptions,
                "app_errors": app_errors,
                "os_emulator_noise_filtered": os_noise_filtered,
                "sanitized_log_file": log_file_path,
            },
            notes=[
                "Dados pessoais, e-mails, CPFs, telefones e tokens foram redigidos automaticamente.",
                "Logs de driver gráfico/emulador/OS foram filtrados para evitar falsos positivos.",
            ],
        )
