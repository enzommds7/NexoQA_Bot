"""Configuração centralizada do Nexo QA Bot v1.0."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil


DEFAULT_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_APP_PATH = Path(r"E:\dev\nexo-future-app")
DEFAULT_FLUTTER_SDK = Path(r"E:\dev\flutter")
DEFAULT_DEVICE_ID = "emulator-5554"
DEFAULT_PACKAGE_NAME = "br.univali.nexofuture.nexo_future_app"
DEFAULT_ACTIVITY_NAME = ".MainActivity"


@dataclass
class AuditConfig:
    """Parâmetros de execução da auditoria do Nexo QA Bot."""

    project_root: Path = field(default_factory=lambda: DEFAULT_PROJECT_ROOT)
    app_path: Path = field(default_factory=lambda: DEFAULT_APP_PATH)
    flutter_sdk: Path = field(default_factory=lambda: DEFAULT_FLUTTER_SDK)
    device_id: str = DEFAULT_DEVICE_ID
    package_name: str = DEFAULT_PACKAGE_NAME
    activity_name: str = DEFAULT_ACTIVITY_NAME
    reports_dir: Path | None = None
    mode: str = "full"
    open_report: bool = True
    skip_ui: bool = False

    def __post_init__(self) -> None:
        self.project_root = Path(self.project_root)
        self.app_path = Path(self.app_path)
        self.flutter_sdk = Path(self.flutter_sdk)
        if self.reports_dir is None:
            self.reports_dir = self.project_root / "reports"
        else:
            self.reports_dir = Path(self.reports_dir)
        self.mode = (self.mode or "full").strip().lower()
        if self.mode not in {"quick", "full"}:
            raise ValueError(f"Modo inválido: {self.mode!r}. Use 'quick' ou 'full'.")

    def resolve_adb_path(self) -> str:
        """Resolve o caminho do executável ADB no Windows ou via PATH."""
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        if local_app_data:
            candidate = (
                Path(local_app_data)
                / "Android"
                / "Sdk"
                / "platform-tools"
                / "adb.exe"
            )
            if candidate.is_file():
                return str(candidate)

        which_adb = shutil.which("adb")
        if which_adb:
            return which_adb

        return "adb"

    def resolve_flutter_path(self) -> str | None:
        """Resolve o executável do Flutter SDK configurado ou no PATH."""
        candidates = [
            self.flutter_sdk / "bin" / "flutter.bat",
            self.flutter_sdk / "bin" / "flutter",
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)

        return shutil.which("flutter")
