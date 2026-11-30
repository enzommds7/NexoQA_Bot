# engine/android.py, by: @enzommds7 - <[enzommds7@gmail.com]> insta: enzzo_lm

"""Controlador ADB para automação de interface e coleta diagnóstica Android."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET


_FOREGROUND_PKG_RE = re.compile(
    r"(?:mCurrentFocus|mFocusedApp|topResumedActivity|mResumedActivity|ResumedActivity)"
    r"[^\r\n]*?\b([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/"
)


class AndroidController:
    """Controla um dispositivo ou emulador Android via ADB."""

    def __init__(
        self,
        device_id: str = "emulator-5554",
        package_name: str = "br.univali.nexofuture.nexo_future_app",
        activity_name: str = ".MainActivity",
        evidence_dir: Path | str | None = None,
    ):
        self.device_id = device_id
        self.package_name = package_name
        self.activity_name = activity_name
        self.evidence_dir = Path(evidence_dir) if evidence_dir else Path("evidence")
        self.adb_path = self._resolve_adb_path()

        self._elements_cache: list[dict] | None = None
        self._elements_cache_ts: float = 0.0
        self._elements_cache_ttl: float = 0.4

        self._fg_cache: str | None = None
        self._fg_cache_ts: float = 0.0
        self._fg_cache_ttl: float = 2.0

        self._device_info_cache: dict | None = None

    @staticmethod
    def _resolve_adb_path() -> str:
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        if local_app_data:
            candidate = os.path.join(
                local_app_data,
                "Android",
                "Sdk",
                "platform-tools",
                "adb.exe",
            )
            if os.path.isfile(candidate):
                return candidate
        which_adb = shutil.which("adb")
        if which_adb:
            return which_adb
        return "adb"

    def _invalidate_ui_cache(self) -> None:
        self._elements_cache = None
        self._elements_cache_ts = 0.0

    def _invalidate_fg_cache(self) -> None:
        self._fg_cache = None
        self._fg_cache_ts = 0.0

    def execute_raw(
        self,
        *args: str,
        timeout: int = 30,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Executa um comando ADB retornando o CompletedProcess completo."""
        return subprocess.run(
            [self.adb_path, "-s", self.device_id, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=check,
        )

    def execute(self, *args: str, timeout: int = 30) -> str:
        result = self.execute_raw(*args, timeout=timeout, check=True)
        return result.stdout.strip()

    def is_connected(self) -> bool:
        try:
            return self.execute("get-state") == "device"
        except (subprocess.SubprocessError, OSError) as error:
            print(f"[DEBUG] {error}")
            return False

    def _unique_evidence_path(self, filename: str) -> Path:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        candidate = self.evidence_dir / filename
        if not candidate.exists():
            return candidate
        stem = candidate.stem
        suffix = candidate.suffix or ".png"
        counter = 2
        while True:
            alt = self.evidence_dir / f"{stem}_{counter}{suffix}"
            if not alt.exists():
                return alt
            counter += 1

    def screenshot(self, filename: str = "screenshot.png") -> Path:
        filepath = self._unique_evidence_path(filename)

        result = subprocess.run(
            [
                self.adb_path,
                "-s",
                self.device_id,
                "exec-out",
                "screencap",
                "-p",
            ],
            capture_output=True,
            timeout=30,
            check=True,
        )

        filepath.write_bytes(result.stdout)
        return filepath

    def dump_ui(self) -> str:
        # Otimiza capturando dump e leitura em uma única chamada ADB sem passar sh -c separado.
        try:
            combined = self.execute(
                "shell",
                "rm -f /sdcard/window.xml && uiautomator dump /sdcard/window.xml >/dev/null 2>&1 && cat /sdcard/window.xml",
            )
            if combined and "<hierarchy" in combined:
                return combined
        except (subprocess.SubprocessError, OSError):
            pass

        self.execute(
            "shell",
            "uiautomator",
            "dump",
            "/sdcard/window.xml",
        )
        return self.execute(
            "shell",
            "cat",
            "/sdcard/window.xml",
        )

    def get_elements(self, force_refresh: bool = False) -> list[dict]:
        now = time.monotonic()
        if (
            not force_refresh
            and self._elements_cache is not None
            and (now - self._elements_cache_ts) < self._elements_cache_ttl
        ):
            return list(self._elements_cache)

        xml = self.dump_ui()
        root = ET.fromstring(xml)

        elements = []
        for node in root.iter("node"):
            element = {
                "text": node.get("text", ""),
                "description": node.get("content-desc", ""),
                "class": node.get("class", ""),
                "clickable": node.get("clickable") == "true",
                "selected": node.get("selected") == "true",
                "checked": node.get("checked") == "true",
                "enabled": node.get("enabled") == "true",
                "bounds": node.get("bounds", ""),
                "password": node.get("password") == "true",
            }
            elements.append(element)

        self._elements_cache = elements
        self._elements_cache_ts = time.monotonic()
        return list(elements)

    def tap(self, x: int, y: int) -> None:
        self._invalidate_ui_cache()
        self.execute(
            "shell",
            "input",
            "tap",
            str(x),
            str(y),
        )

    def click_by_text(self, text: str) -> bool:
        elements = self.get_elements()

        for element in elements:
            name = element["text"] or element["description"]

            if name.strip().casefold() != text.casefold():
                continue

            if not element["clickable"]:
                continue

            bounds = re.findall(r"\d+", element["bounds"])
            if len(bounds) != 4:
                continue

            x1, y1, x2, y2 = map(int, bounds)
            if x2 <= x1 or y2 <= y1:
                continue

            x = (x1 + x2) // 2
            y = (y1 + y2) // 2

            self.tap(x, y)
            return True

        return False

    def wait_for_text(self, text: str, timeout: int = 15) -> bool:
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            elements = self.get_elements(force_refresh=True)

            for element in elements:
                name = element["text"] or element["description"]
                if text.casefold() in name.casefold():
                    return True

            time.sleep(1)

        return False

    def back(self) -> None:
        self._invalidate_ui_cache()
        self._invalidate_fg_cache()
        self.execute(
            "shell",
            "input",
            "keyevent",
            "4",
        )

    def get_foreground_package(self, force_refresh: bool = False) -> str | None:
        """Identifica o package atualmente em primeiro plano no dispositivo."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._fg_cache is not None
            and (now - self._fg_cache_ts) < self._fg_cache_ttl
        ):
            return self._fg_cache

        for dump_cmd in (
            ("shell", "dumpsys", "window"),
            ("shell", "dumpsys", "activity", "activities"),
        ):
            try:
                proc = self.execute_raw(*dump_cmd, timeout=15, check=False)
                output = proc.stdout or ""
                for line in output.splitlines():
                    if any(
                        marker in line
                        for marker in (
                            "mCurrentFocus",
                            "mFocusedApp",
                            "topResumedActivity",
                            "mResumedActivity",
                            "ResumedActivity",
                        )
                    ):
                        match = _FOREGROUND_PKG_RE.search(line)
                        if match:
                            pkg = match.group(1)
                            self._fg_cache = pkg
                            self._fg_cache_ts = time.monotonic()
                            return pkg
            except (subprocess.SubprocessError, OSError):
                continue

        return None

    def is_app_in_foreground(self, force_refresh: bool = False) -> bool:
        """Verifica se o package alvo está em primeiro plano."""
        fg = self.get_foreground_package(force_refresh=force_refresh)
        return fg == self.package_name

    def ensure_app_foreground(self, max_attempts: int = 2) -> bool:
        """Garante que o aplicativo alvo esteja em primeiro plano antes de interagir."""
        if self.is_app_in_foreground():
            return True

        for attempt in range(max_attempts):
            fg = self.get_foreground_package(force_refresh=True)
            if fg == self.package_name:
                return True
            print(
                f"[NAV] Package em foco '{fg or 'desconhecido'}' difere do alvo; "
                f"trazendo '{self.package_name}' para primeiro plano ({attempt + 1}/{max_attempts})..."
            )
            try:
                self.launch_app()
            except (subprocess.SubprocessError, OSError) as error:
                print(f"[WARN] Falha ao reabrir aplicativo: {error}")
                continue
            if self.is_app_in_foreground(force_refresh=True):
                return True

        return False

    def go_to_home(self, max_attempts: int = 8) -> bool:
        names: list[str] = []
        for attempt in range(max_attempts):
            if not self.is_app_in_foreground():
                self.ensure_app_foreground(max_attempts=1)

            elements = self.get_elements(force_refresh=True)
            names = [
                (element["text"] or element["description"]).strip()
                for element in elements
            ]

            if "Vagas" in names and "Todas" in names:
                print("[OK] Tela inicial localizada.")
                return True

            if "Back" in names:
                print("[NAV] Retornando uma tela...")
                self.back()
            else:
                print(
                    f"[NAV] Aguardando interface... "
                    f"({attempt + 1}/{max_attempts})"
                )

            time.sleep(2)

        print(f"[DEBUG] Elementos encontrados: {names}")
        return False

    def launch_app(self) -> None:
        self._invalidate_ui_cache()
        self._invalidate_fg_cache()
        component = f"{self.package_name}/{self.activity_name}"
        self.execute(
            "shell",
            "am",
            "start",
            "-W",
            "-n",
            component,
        )
        time.sleep(3)

    def is_logged_in(self) -> bool:
        elements = self.get_elements()

        return any(
            element["description"] == "Sair"
            and element["clickable"]
            and element["enabled"]
            for element in elements
        )

    def ensure_logged_out(self) -> bool:
        if not self.go_to_home():
            return False

        if self.is_logged_in():
            print("[SESSION] Usuario autenticado.")
            print("[SESSION] Encerrando sessao...")

            if not self.click_by_text("Sair"):
                return False

        if self.wait_for_text("Entrar", timeout=15):
            print("[SESSION] Modo visitante confirmado.")
            return True

        return False

    def type_text(self, text: str) -> None:
        self._invalidate_ui_cache()
        escaped = text.replace(" ", "%s")

        self.execute(
            "shell",
            "input",
            "text",
            escaped,
        )

    def click_input(self) -> bool:
        elements = self.get_elements()

        for element in elements:
            if element["class"] != "android.widget.EditText":
                continue

            if not element["enabled"]:
                continue

            bounds = re.findall(r"\d+", element["bounds"])
            if len(bounds) != 4:
                continue

            x1, y1, x2, y2 = map(int, bounds)
            if x2 <= x1 or y2 <= y1:
                continue

            x = (x1 + x2) // 2
            y = (y1 + y2) // 2

            self.tap(x, y)
            return True

        return False

    def clear_input(self) -> None:
        self._invalidate_ui_cache()
        self.execute(
            "shell",
            "input",
            "keyevent",
            "123",
        )

        self.execute(
            "shell",
            "input",
            "keyevent",
            *(["67"] * 50),
        )

    def click_input_by_index(self, index: int) -> bool:
        elements = self.get_elements()

        inputs = [
            element for element in elements
            if element["class"] == "android.widget.EditText"
            and element["enabled"]
        ]

        if not 0 <= index < len(inputs):
            return False

        bounds = re.findall(r"\d+", inputs[index]["bounds"])
        if len(bounds) != 4:
            return False

        x1, y1, x2, y2 = map(int, bounds)
        if x2 <= x1 or y2 <= y1:
            return False

        self.tap(
            (x1 + x2) // 2,
            (y1 + y2) // 2,
        )
        return True

    def get_app_pid(self) -> int | None:
        """Retorna o PID atual do processo do aplicativo auditado."""
        try:
            proc = self.execute_raw("shell", "pidof", self.package_name, timeout=10)
            out = (proc.stdout or "").strip()
            if not out:
                return None
            first_pid = out.split()[0]
            return int(first_pid)
        except (subprocess.SubprocessError, OSError, ValueError):
            return None

    def get_device_info(self, force_refresh: bool = False) -> dict:
        """Coleta metadados do dispositivo e do pacote instalado (com cache)."""
        if self._device_info_cache is not None and not force_refresh:
            return dict(self._device_info_cache)

        info: dict[str, object] = {
            "device_id": self.device_id,
            "package_name": self.package_name,
            "is_emulator": self.device_id.startswith("emulator-"),
            "is_debuggable": False,
            "android_version": "",
            "device_model": "",
            "hardware": "",
            "app_version_name": "",
            "app_version_code": "",
        }

        try:
            prop_proc = self.execute_raw(
                "shell",
                "getprop ro.kernel.qemu; echo '|'; getprop ro.hardware; echo '|'; "
                "getprop ro.build.version.release; echo '|'; getprop ro.product.model",
                timeout=10,
            )
            parts = [p.strip() for p in (prop_proc.stdout or "").split("|")]
            if len(parts) >= 4:
                qemu, hardware, release, model = parts[:4]
                info["hardware"] = hardware
                info["android_version"] = release
                info["device_model"] = model
                if (
                    qemu == "1"
                    or hardware.lower() in {"ranchu", "goldfish"}
                    or self.device_id.startswith("emulator-")
                ):
                    info["is_emulator"] = True
        except (subprocess.SubprocessError, OSError):
            pass

        try:
            pkg_proc = self.execute_raw(
                "shell", "dumpsys", "package", self.package_name, timeout=15
            )
            pkg_out = pkg_proc.stdout or ""
            info["is_debuggable"] = "DEBUGGABLE" in pkg_out
            ver_name = re.search(r"versionName=([^\s]+)", pkg_out)
            ver_code = re.search(r"versionCode=(\d+)", pkg_out)
            if ver_name:
                info["app_version_name"] = ver_name.group(1)
            if ver_code:
                info["app_version_code"] = ver_code.group(1)
        except (subprocess.SubprocessError, OSError):
            pass

        self._device_info_cache = dict(info)
        return info
