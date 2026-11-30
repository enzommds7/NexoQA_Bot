"""Scanner de segurança (Android, segredos, dependências OSV, Firestore Rules e Emulator Suite)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from engine.config import DEFAULT_PROJECT_ROOT
from engine.models import (
    CLASS_APROVADA,
    CLASS_CONFIRMADA,
    CLASS_FALSO_POSITIVO,
    CLASS_NAO_EXECUTADA,
    CLASS_SUSPEITA,
    Finding,
    ModuleReport,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
)
from engine.sanitizer import mask_secret


_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE",
    "android.permission.SEND_SMS",
    "android.permission.READ_SMS",
}

_SKIP_DIRS = {
    ".git",
    ".dart_tool",
    "build",
    "node_modules",
    ".gradle",
    ".kotlin",
    "coverage",
    ".idea",
    "ios",
}

_TEXT_EXTENSIONS = {
    ".dart",
    ".yaml",
    ".yml",
    ".json",
    ".xml",
    ".kts",
    ".gradle",
    ".properties",
    ".rules",
    ".mjs",
    ".js",
    ".ts",
    ".env",
    ".txt",
}

_FIREBASE_PUBLIC_KEY_FILES = {
    "firebase_options.dart",
    "google-services.json",
    "googleservice-info.plist",
}

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "Chave Privada PEM",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        SEVERITY_CRITICAL,
    ),
    (
        "Service Account JSON",
        re.compile(r'"type"\s*:\s*"service_account"'),
        SEVERITY_CRITICAL,
    ),
    (
        "AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        SEVERITY_CRITICAL,
    ),
    (
        "GitHub Token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b"),
        SEVERITY_CRITICAL,
    ),
    (
        "Stripe Secret Key",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"),
        SEVERITY_CRITICAL,
    ),
    (
        "Slack Token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        SEVERITY_HIGH,
    ),
]

_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_SUSPICIOUS_HARDCODED_RE = re.compile(
    r"""(?i)\b(client_secret|jwt_secret|private_key|db_password|api_secret)\s*[:=]\s*["']([^"'\r\n]{8,})["']"""
)


def parse_pubspec_lock(lock_text: str) -> list[dict[str, str]]:
    """Extrai pacotes e versões do `pubspec.lock` usando apenas stdlib."""
    packages: list[dict[str, str]] = []
    in_packages = False
    current_name: str | None = None
    current_dep = ""
    current_source = ""
    current_version = ""

    def flush() -> None:
        nonlocal current_name, current_dep, current_source, current_version
        if current_name and current_version and current_source == "hosted":
            packages.append(
                {
                    "name": current_name,
                    "version": current_version,
                    "dependency": current_dep,
                    "ecosystem": "Pub",
                }
            )
        current_name = None
        current_dep = ""
        current_source = ""
        current_version = ""

    for raw_line in (lock_text or "").splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0:
            if stripped == "packages:":
                in_packages = True
                continue
            elif in_packages:
                flush()
                in_packages = False
            continue

        if not in_packages:
            continue

        if indent == 2 and stripped.endswith(":"):
            flush()
            current_name = stripped[:-1].strip().strip('"').strip("'")
        elif indent == 4 and current_name:
            if stripped.startswith("dependency:"):
                current_dep = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            elif stripped.startswith("source:"):
                current_source = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            elif stripped.startswith("version:"):
                current_version = stripped.split(":", 1)[1].strip().strip('"').strip("'")

    flush()
    return packages


def parse_npm_lock(lock_json_text: str) -> list[dict[str, str]]:
    """Extrai dependências npm de `package-lock.json`."""
    try:
        data = json.loads(lock_json_text)
    except json.JSONDecodeError:
        return []

    seen: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []

    raw_packages = data.get("packages") or {}
    for pkg_path, info in raw_packages.items():
        if not pkg_path or not isinstance(info, dict):
            continue
        version = info.get("version")
        if not version:
            continue
        name = pkg_path.split("node_modules/")[-1]
        key = (name, str(version))
        if key not in seen:
            seen.add(key)
            packages.append(
                {
                    "name": name,
                    "version": str(version),
                    "dependency": "dev" if info.get("dev") else "direct",
                    "ecosystem": "npm",
                }
            )

    return packages


def _extract_java_major(java_exe: str) -> int:
    try:
        proc = subprocess.run(
            [java_exe, "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
        m = re.search(r'version\s+"(\d+)', combined)
        if m:
            return int(m.group(1))
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
    return 0


def _find_java_21(tools_dir: Path | None = None) -> str | None:
    candidates: list[str] = []
    if tools_dir:
        java_root = Path(tools_dir) / "java21"
        if java_root.is_dir():
            candidates.append(str(java_root / "bin" / "java.exe"))
            candidates.append(str(java_root / "bin" / "java"))
            for child in sorted(java_root.iterdir()):
                if child.is_dir():
                    candidates.append(str(child / "bin" / "java.exe"))
                    candidates.append(str(child / "bin" / "java"))
    if os.environ.get("JAVA_HOME"):
        candidates.append(str(Path(os.environ["JAVA_HOME"]) / "bin" / "java.exe"))
        candidates.append(str(Path(os.environ["JAVA_HOME"]) / "bin" / "java"))
    which_java = shutil.which("java")
    if which_java:
        candidates.append(which_java)
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates.append(str(Path(prog_files) / "Android" / "Android Studio" / "jbr" / "bin" / "java.exe"))
    if local_app:
        candidates.append(str(Path(local_app) / "Programs" / "Android Studio" / "jbr" / "bin" / "java.exe"))

    for cand in candidates:
        if cand and Path(cand).is_file() and _extract_java_major(cand) >= 21:
            return cand
    return None


def _find_firebase_cli(tools_dir: Path | None = None) -> tuple[str | None, bool]:
    """Localiza o executável do Firebase CLI (retorna caminho e se é npx)."""
    if tools_dir:
        bin_dir = Path(tools_dir) / "firebase-tools" / "node_modules" / ".bin"
        for name in ("firebase.cmd", "firebase"):
            cand = bin_dir / name
            if cand.is_file():
                return str(cand), False

    for name in ("firebase.cmd", "firebase"):
        which_fb = shutil.which(name)
        if which_fb:
            return which_fb, False

    for name in ("npx.cmd", "npx"):
        which_npx = shutil.which(name)
        if which_npx:
            return which_npx, True

    return None, False


class SecurityScanner:
    """Audita configurações Android, segredos, dependências, Firestore Rules e testes isolados."""

    def __init__(
        self,
        app_path: Path,
        package_name: str,
        device_info: dict[str, Any] | None = None,
        tools_dir: Path | None = None,
        sandbox_dir: Path | None = None,
    ):
        self.app_path = Path(app_path)
        self.package_name = package_name
        self.device_info = device_info or {}
        self.tools_dir = Path(tools_dir) if tools_dir is not None else (DEFAULT_PROJECT_ROOT / ".tools")
        self.sandbox_dir = (
            Path(sandbox_dir)
            if sandbox_dir is not None
            else (DEFAULT_PROJECT_ROOT / ".firestore_sandbox")
        )

    def run(self, run_emulator_tests: bool = True) -> ModuleReport:
        """Executa todas as verificações de segurança sem modificar o app auditado."""
        t0 = time.monotonic()

        if not self.app_path.is_dir():
            return ModuleReport(
                module="security",
                title="Security Scanner",
                status="NAO_EXECUTADA",
                summary=f"Diretório do aplicativo não encontrado: {self.app_path}",
                duration=round(time.monotonic() - t0, 2),
                findings=[
                    Finding(
                        finding_id="SEC-000",
                        module="security",
                        title="Auditoria de segurança não executada",
                        description=f"Caminho inválido: {self.app_path}",
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        recommendation="Verifique o caminho do projeto auditado.",
                    )
                ],
            )

        findings: list[Finding] = []
        metrics: dict[str, Any] = {}

        manifest_metrics = self.audit_android_config(findings)
        secrets_metrics = self.scan_secrets(findings)
        deps_metrics = self.scan_dependencies(findings)
        rules_metrics = self.audit_firestore_rules(findings)
        emu_metrics = self.run_firestore_emulator_tests(findings, enabled=run_emulator_tests)

        metrics["android_config"] = manifest_metrics
        metrics["secrets_scan"] = secrets_metrics
        metrics["dependencies"] = deps_metrics
        metrics["firestore_rules"] = rules_metrics
        metrics["firestore_emulator_tests"] = emu_metrics

        confirmed_high = sum(
            1
            for f in findings
            if f.classification == CLASS_CONFIRMADA
            and f.severity in {SEVERITY_CRITICAL, SEVERITY_HIGH}
        )
        attention = sum(
            1
            for f in findings
            if f.classification in {CLASS_CONFIRMADA, CLASS_SUSPEITA}
            and f.severity in {SEVERITY_MEDIUM, SEVERITY_LOW}
        )

        status = "FALHA" if confirmed_high > 0 else ("ATENCAO" if attention > 0 else "OK")

        confirmed_count = sum(1 for f in findings if f.classification == CLASS_CONFIRMADA)
        suspected_count = sum(1 for f in findings if f.classification == CLASS_SUSPEITA)
        fp_count = sum(1 for f in findings if f.classification == CLASS_FALSO_POSITIVO)
        not_exec_count = sum(1 for f in findings if f.classification == CLASS_NAO_EXECUTADA)

        summary = (
            f"Confirmadas: {confirmed_count} | Suspeitas: {suspected_count} | "
            f"Falsos positivos: {fp_count} | Não executadas: {not_exec_count}"
        )

        return ModuleReport(
            module="security",
            title="Security Scanner",
            status=status,
            summary=summary,
            duration=round(time.monotonic() - t0, 2),
            findings=findings,
            metrics=metrics,
            notes=[
                "Chaves públicas de configuração do Firebase (firebase_options.dart / google-services.json) são tratadas como falsos positivos por desenho da plataforma.",
                "Testes ativos das regras Firestore exigem ambiente estritamente isolado (Firebase Emulator Suite).",
            ],
        )

    def audit_android_config(self, findings: list[Finding]) -> dict[str, Any]:
        """Audita AndroidManifest.xml (main/debug/profile) e build.gradle.kts."""
        main_manifest = self.app_path / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
        debug_manifest = self.app_path / "android" / "app" / "src" / "debug" / "AndroidManifest.xml"
        gradle_kts = self.app_path / "android" / "app" / "build.gradle.kts"
        gradle_groovy = self.app_path / "android" / "app" / "build.gradle"

        declared_permissions: list[str] = []
        exported_components: list[dict[str, Any]] = []

        if main_manifest.is_file():
            try:
                root = ET.fromstring(main_manifest.read_text(encoding="utf-8", errors="replace"))
            except ET.ParseError as error:
                findings.append(
                    Finding(
                        finding_id="SEC-AND-PARSE",
                        module="security",
                        title="Falha ao analisar AndroidManifest.xml",
                        description=str(error),
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        location=str(main_manifest),
                    )
                )
                return {"permissions": [], "exported_components": []}

            for perm in root.findall("uses-permission"):
                name = perm.get(f"{_ANDROID_NS}name") or ""
                if name:
                    declared_permissions.append(name)

            dangerous_found = [p for p in declared_permissions if p in _DANGEROUS_PERMISSIONS]
            if dangerous_found:
                findings.append(
                    Finding(
                        finding_id="SEC-AND-001",
                        module="security",
                        title="Permissões sensíveis declaradas no AndroidManifest",
                        description=f"Foram detectadas {len(dangerous_found)} permissões perigosas.",
                        severity=SEVERITY_MEDIUM,
                        classification=CLASS_SUSPEITA,
                        evidence=", ".join(dangerous_found),
                        location=str(main_manifest),
                        recommendation="Confirmar que todas as permissões declaradas seguem o princípio do menor privilégio.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="SEC-AND-001",
                        module="security",
                        title="Nenhuma permissão perigosa declarada no manifesto principal",
                        description=(
                            f"Permissões declaradas no main/AndroidManifest.xml: "
                            f"{len(declared_permissions)}."
                        ),
                        severity=SEVERITY_INFO,
                        classification=CLASS_APROVADA,
                        location=str(main_manifest),
                        recommendation="Manter apenas permissões estritamente necessárias.",
                    )
                )

            app_elem = root.find("application")
            if app_elem is not None:
                debuggable = app_elem.get(f"{_ANDROID_NS}debuggable")
                if debuggable == "true":
                    findings.append(
                        Finding(
                            finding_id="SEC-AND-002",
                            module="security",
                            title="android:debuggable=\"true\" explícito no manifesto principal",
                            description="Mantém o aplicativo depurável inclusive em builds de release.",
                            severity=SEVERITY_CRITICAL,
                            classification=CLASS_CONFIRMADA,
                            location=str(main_manifest),
                            recommendation="Remover android:debuggable=\"true\" do AndroidManifest principal.",
                        )
                    )

                cleartext = app_elem.get(f"{_ANDROID_NS}usesCleartextTraffic")
                if cleartext == "true":
                    findings.append(
                        Finding(
                            finding_id="SEC-AND-003",
                            module="security",
                            title="Tráfego HTTP em texto claro habilitado (usesCleartextTraffic=true)",
                            description="Permite conexões HTTP sem criptografia TLS.",
                            severity=SEVERITY_HIGH,
                            classification=CLASS_CONFIRMADA,
                            location=str(main_manifest),
                            recommendation="Definir android:usesCleartextTraffic=\"false\" e exigir HTTPS.",
                        )
                    )

                allow_backup = app_elem.get(f"{_ANDROID_NS}allowBackup")
                if allow_backup == "true":
                    findings.append(
                        Finding(
                            finding_id="SEC-AND-004",
                            module="security",
                            title="android:allowBackup=\"true\" configurado explicitamente",
                            description="Dados locais do app podem ser incluídos em backups ADB/nuvem.",
                            severity=SEVERITY_MEDIUM,
                            classification=CLASS_CONFIRMADA,
                            location=str(main_manifest),
                            recommendation="Definir android:allowBackup=\"false\" ou configurar dataExtractionRules.",
                        )
                    )
                elif allow_backup is None:
                    findings.append(
                        Finding(
                            finding_id="SEC-AND-004",
                            module="security",
                            title="android:allowBackup omitido no AndroidManifest",
                            description=(
                                "Quando omitido, o padrão do Android habilita backup automático de dados locais "
                                "(em Android 12+ protegido por regras padrão, mas explícito reduz risco)."
                            ),
                            severity=SEVERITY_LOW,
                            classification=CLASS_SUSPEITA,
                            location=str(main_manifest),
                            recommendation="Definir explicitamente android:allowBackup=\"false\" se não houver necessidade de backup local.",
                        )
                    )

                for tag_name in ("activity", "service", "receiver", "provider"):
                    for comp in app_elem.findall(tag_name):
                        comp_name = comp.get(f"{_ANDROID_NS}name", tag_name)
                        exported = comp.get(f"{_ANDROID_NS}exported")
                        perm_attr = comp.get(f"{_ANDROID_NS}permission")
                        is_launcher = False
                        for intent_filter in comp.findall("intent-filter"):
                            actions = {
                                a.get(f"{_ANDROID_NS}name")
                                for a in intent_filter.findall("action")
                            }
                            cats = {
                                c.get(f"{_ANDROID_NS}name")
                                for c in intent_filter.findall("category")
                            }
                            if (
                                "android.intent.action.MAIN" in actions
                                and "android.intent.category.LAUNCHER" in cats
                            ):
                                is_launcher = True
                        if exported == "true":
                            exported_components.append(
                                {
                                    "type": tag_name,
                                    "name": comp_name,
                                    "is_launcher": is_launcher,
                                    "permission": perm_attr,
                                }
                            )
                            if is_launcher:
                                findings.append(
                                    Finding(
                                        finding_id="SEC-AND-005",
                                        module="security",
                                        title=f"Activity principal exportada ({comp_name}) — padrão LAUNCHER",
                                        description=(
                                            "android:exported=\"true\" é obrigatório para a Activity de entrada "
                                            "(MAIN/LAUNCHER) em Android 12+ (targetSdk >= 31)."
                                        ),
                                        severity=SEVERITY_INFO,
                                        classification=CLASS_FALSO_POSITIVO,
                                        location=str(main_manifest),
                                        recommendation="Nenhuma ação necessária; comportamento esperado pelo Android.",
                                    )
                                )
                            elif not perm_attr:
                                findings.append(
                                    Finding(
                                        finding_id="SEC-AND-006",
                                        module="security",
                                        title=f"Componente exportado sem permissão ({tag_name}: {comp_name})",
                                        description="Componente pode ser invocado por outros aplicativos no dispositivo.",
                                        severity=SEVERITY_MEDIUM,
                                        classification=CLASS_SUSPEITA,
                                        location=str(main_manifest),
                                        recommendation="Restringir exported=\"false\" ou exigir android:permission adequada.",
                                    )
                                )

        if debug_manifest.is_file():
            dbg_text = debug_manifest.read_text(encoding="utf-8", errors="replace")
            if "android.permission.INTERNET" in dbg_text:
                declared_permissions.append("android.permission.INTERNET (debug)")

        gradle_path = gradle_kts if gradle_kts.is_file() else (gradle_groovy if gradle_groovy.is_file() else None)
        gradle_info: dict[str, Any] = {"path": str(gradle_path) if gradle_path else ""}
        if gradle_path:
            g_text = gradle_path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"release\s*\{[\s\S]*?signingConfigs\.getByName\(\s*\"debug\"\s*\)", g_text):
                gradle_info["release_uses_debug_signing"] = True
                findings.append(
                    Finding(
                        finding_id="SEC-AND-007",
                        module="security",
                        title="Build release configurada com assinatura de debug no Gradle",
                        description=(
                            "O bloco `buildTypes.release` utiliza `signingConfigs.getByName(\"debug\")`. "
                            "Não deve ser usada para distribuição em produção/Play Store."
                        ),
                        severity=SEVERITY_HIGH,
                        classification=CLASS_CONFIRMADA,
                        location=str(gradle_path),
                        recommendation="Configurar keystore dedicado de release via variáveis de ambiente ou keystore.properties fora do Git.",
                    )
                )
            else:
                gradle_info["release_uses_debug_signing"] = False

            has_minify = bool(
                re.search(r"(?:isMinifyEnabled|minifyEnabled)\s*=\s*true", g_text)
            )
            gradle_info["minify_enabled"] = has_minify
            if not has_minify:
                findings.append(
                    Finding(
                        finding_id="SEC-AND-008",
                        module="security",
                        title="Ofuscação/minificação R8 não configurada explicitamente no Gradle",
                        description="Sem `isMinifyEnabled = true`, o código Java/Kotlin de release permanece sem redução/ofuscação adicional.",
                        severity=SEVERITY_LOW,
                        classification=CLASS_SUSPEITA,
                        location=str(gradle_path),
                        recommendation="Habilitar `isMinifyEnabled = true` e `--obfuscate --split-debug-info` na pipeline de release.",
                    )
                )

        return {
            "permissions": declared_permissions,
            "exported_components": exported_components,
            "gradle": gradle_info,
            "device_is_debuggable": bool(self.device_info.get("is_debuggable", False)),
        }

    def scan_secrets(self, findings: list[Finding]) -> dict[str, Any]:
        """Varre código e configurações buscando segredos reais, evitando falsos positivos do Firebase."""
        scanned_files = 0
        real_secrets = 0
        firebase_public_keys = 0
        suspicious_count = 0

        for root_dir, dir_names, file_names in os.walk(self.app_path):
            dir_names[:] = [d for d in dir_names if d not in _SKIP_DIRS]
            for fname in file_names:
                fpath = Path(root_dir) / fname
                if fpath.suffix.lower() not in _TEXT_EXTENSIONS and fname not in {
                    "firestore.rules",
                    ".env",
                }:
                    continue
                if fpath.stat().st_size > 1_000_000:
                    continue
                scanned_files += 1
                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                rel_path = str(fpath.relative_to(self.app_path)).replace("\\", "/")
                fname_lower = fname.lower()
                is_test_file = (
                    rel_path.startswith("test/")
                    or rel_path.startswith("integration_test/")
                    or rel_path.startswith("testes_regras/")
                )

                # 1. Padrões fortes de segredos privados
                for label, pattern, sev in _SECRET_PATTERNS:
                    if pattern.search(content):
                        real_secrets += 1
                        findings.append(
                            Finding(
                                finding_id=f"SEC-KEY-{real_secrets:03d}",
                                module="security",
                                title=f"Possível credencial privada exposta ({label})",
                                description=f"Padrão compatível com {label} encontrado em {rel_path}.",
                                severity=sev,
                                classification=CLASS_CONFIRMADA,
                                location=rel_path,
                                recommendation="Revogar imediatamente a credencial, remover do histórico Git e injetar via cofre/variável segura.",
                            )
                        )

                # 2. Chaves de API Google/Firebase (AIza...)
                for match in _GCP_API_KEY_RE.finditer(content):
                    masked = mask_secret(match.group(0))
                    if fname_lower in _FIREBASE_PUBLIC_KEY_FILES:
                        firebase_public_keys += 1
                        findings.append(
                            Finding(
                                finding_id=f"SEC-FBKEY-{firebase_public_keys:03d}",
                                module="security",
                                title=f"Chave pública de configuração Firebase em {fname}",
                                description=(
                                    f"Chave {masked} identificada em {rel_path}. Chaves de cliente Firebase/Android "
                                    "são públicas por design e servem para identificar o projeto Firebase."
                                ),
                                severity=SEVERITY_INFO,
                                classification=CLASS_FALSO_POSITIVO,
                                location=rel_path,
                                recommendation=(
                                    "Garantir proteção via Regras de Segurança do Firestore, restrições de API Key "
                                    "por pacote/SHA-1 no Google Cloud Console e Firebase App Check."
                                ),
                            )
                        )
                    else:
                        suspicious_count += 1
                        findings.append(
                            Finding(
                                finding_id=f"SEC-GCP-{suspicious_count:03d}",
                                module="security",
                                title="Chave API Google (AIza...) fora de arquivo padrão do Firebase",
                                description=f"Chave {masked} encontrada em {rel_path}.",
                                severity=SEVERITY_MEDIUM,
                                classification=CLASS_SUSPEITA,
                                location=rel_path,
                                recommendation="Confirmar se a chave possui restrições de uso no Google Cloud Console.",
                            )
                        )

                # 3. Atribuições suspeitas fora de testes
                if not is_test_file:
                    for match in _SUSPICIOUS_HARDCODED_RE.finditer(content):
                        suspicious_count += 1
                        var_name = match.group(1)
                        findings.append(
                            Finding(
                                finding_id=f"SEC-CRED-{suspicious_count:03d}",
                                module="security",
                                title=f"Atribuição suspeita de segredo hardcoded ({var_name})",
                                description=f"Literal atribuído a `{var_name}` encontrado em {rel_path}.",
                                severity=SEVERITY_MEDIUM,
                                classification=CLASS_SUSPEITA,
                                location=rel_path,
                                recommendation="Substituir segredos fixos por variáveis de ambiente ou armazenamento seguro.",
                            )
                        )

        if real_secrets == 0 and suspicious_count == 0:
            findings.append(
                Finding(
                    finding_id="SEC-KEY-OK",
                    module="security",
                    title="Nenhum segredo privado ou credencial hardcoded encontrado",
                    description=f"Varredura concluída em {scanned_files} arquivos do projeto.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Manter política de não versionar chaves privadas ou tokens no repositório.",
                )
            )

        return {
            "scanned_files": scanned_files,
            "real_secrets_found": real_secrets,
            "firebase_public_keys_classified_fp": firebase_public_keys,
            "suspicious_items": suspicious_count,
        }

    def scan_dependencies(self, findings: list[Finding]) -> dict[str, Any]:
        """Audita vulnerabilidades conhecidas em dependências via OSV-Scanner ou API oficial OSV.dev."""
        pubspec_lock = self.app_path / "pubspec.lock"
        npm_lock = self.app_path / "testes_regras" / "package-lock.json"

        pub_pkgs = (
            parse_pubspec_lock(pubspec_lock.read_text(encoding="utf-8", errors="replace"))
            if pubspec_lock.is_file()
            else []
        )
        npm_pkgs = (
            parse_npm_lock(npm_lock.read_text(encoding="utf-8", errors="replace"))
            if npm_lock.is_file()
            else []
        )
        all_pkgs = pub_pkgs + npm_pkgs

        if not all_pkgs:
            findings.append(
                Finding(
                    finding_id="SEC-DEP-000",
                    module="security",
                    title="Arquivos de lock de dependências não encontrados",
                    description="Nem pubspec.lock nem package-lock.json foram localizados.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Garantir geração de pubspec.lock antes de auditar dependências.",
                )
            )
            return {"pub_packages": 0, "npm_packages": 0, "method": "none", "vulnerabilities": []}

        osv_cli = shutil.which("osv-scanner")
        vulns: list[dict[str, Any]] = []
        method = "osv.dev_api"
        error_reason = ""

        if osv_cli:
            method = "osv-scanner"
            vulns, error_reason = self._scan_with_osv_cli(osv_cli, [p for p in (pubspec_lock, npm_lock) if p.is_file()])
            if error_reason:
                # Fallback para API OSV.dev caso o CLI falhe
                method = "osv.dev_api"
                vulns, error_reason = self._scan_with_osv_api(all_pkgs)
        else:
            vulns, error_reason = self._scan_with_osv_api(all_pkgs)

        if error_reason:
            findings.append(
                Finding(
                    finding_id="SEC-DEP-000",
                    module="security",
                    title="Verificação de vulnerabilidades em dependências não executada",
                    description=f"Não foi possível consultar OSV-Scanner nem API OSV.dev: {error_reason}",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Instalar `osv-scanner` ou garantir acesso HTTPS à API api.osv.dev.",
                )
            )
            return {
                "pub_packages": len(pub_pkgs),
                "npm_packages": len(npm_pkgs),
                "method": method,
                "error": error_reason,
                "vulnerabilities": [],
            }

        if not vulns:
            findings.append(
                Finding(
                    finding_id="SEC-DEP-OK",
                    module="security",
                    title="Nenhuma vulnerabilidade conhecida reportada pelo OSV",
                    description=(
                        f"Consultadas {len(pub_pkgs)} dependências Dart/Pub e "
                        f"{len(npm_pkgs)} dependências auxiliares npm via {method}."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    recommendation="Manter revisão periódica de `pubspec.lock` e dependências auxiliares.",
                )
            )
        else:
            for idx, v in enumerate(vulns, 1):
                eco = v.get("ecosystem", "")
                pkg = v.get("package", "")
                ver = v.get("version", "")
                ids = ", ".join(v.get("ids", []))
                is_dev_npm = eco == "npm"
                sev = SEVERITY_LOW if is_dev_npm else SEVERITY_HIGH
                scope_note = (
                    " (dependência de testes locais em testes_regras/, não empacotada no APK)"
                    if is_dev_npm
                    else " (dependência do aplicativo Flutter)"
                )
                findings.append(
                    Finding(
                        finding_id=f"SEC-DEP-{idx:03d}",
                        module="security",
                        title=f"Vulnerabilidade conhecida em {pkg}@{ver} ({eco})",
                        description=f"IDs OSV: {ids}{scope_note}. {v.get('summary', '')}".strip(),
                        severity=sev,
                        classification=CLASS_CONFIRMADA,
                        location="testes_regras/package-lock.json" if is_dev_npm else "pubspec.lock",
                        recommendation=f"Atualizar `{pkg}` para versão corrigida conforme aviso {ids}.",
                    )
                )

        return {
            "pub_packages": len(pub_pkgs),
            "npm_packages": len(npm_pkgs),
            "method": method,
            "vulnerabilities": vulns,
        }

    def _scan_with_osv_cli(
        self, osv_cli: str, lockfiles: list[Path]
    ) -> tuple[list[dict[str, Any]], str]:
        vulns: list[dict[str, Any]] = []
        for lockfile in lockfiles:
            try:
                proc = subprocess.run(
                    [osv_cli, "--format", "json", "--lockfile", str(lockfile)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=60,
                    check=False,
                )
                if proc.returncode not in {0, 1}:
                    return [], (proc.stderr or f"exit {proc.returncode}").strip()
                data = json.loads(proc.stdout or "{}")
                for res in data.get("results", []):
                    for pkg_entry in res.get("packages", []):
                        pkg_info = pkg_entry.get("package", {})
                        pkg_vulns = pkg_entry.get("vulnerabilities", [])
                        if pkg_vulns:
                            vulns.append(
                                {
                                    "package": pkg_info.get("name", ""),
                                    "version": pkg_info.get("version", ""),
                                    "ecosystem": pkg_info.get("ecosystem", ""),
                                    "ids": [item.get("id", "") for item in pkg_vulns],
                                    "summary": (pkg_vulns[0].get("summary") or "")[:200],
                                }
                            )
            except (subprocess.SubprocessError, OSError, json.JSONDecodeError) as error:
                return [], str(error)
        return vulns, ""

    def _scan_with_osv_api(
        self, packages: list[dict[str, str]]
    ) -> tuple[list[dict[str, Any]], str]:
        vulns: list[dict[str, Any]] = []
        batch_size = 100
        try:
            for start in range(0, len(packages), batch_size):
                chunk = packages[start : start + batch_size]
                payload = {
                    "queries": [
                        {
                            "package": {
                                "name": pkg["name"],
                                "ecosystem": pkg["ecosystem"],
                            },
                            "version": pkg["version"],
                        }
                        for pkg in chunk
                    ]
                }
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/querybatch",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))

                results = body.get("results", [])
                for pkg, res in zip(chunk, results):
                    found = res.get("vulns") or []
                    if not found:
                        continue
                    ids = [item.get("id", "") for item in found if item.get("id")]
                    summary = ""
                    if ids:
                        summary = self._fetch_osv_summary(ids[0])
                    vulns.append(
                        {
                            "package": pkg["name"],
                            "version": pkg["version"],
                            "ecosystem": pkg["ecosystem"],
                            "ids": ids,
                            "summary": summary,
                        }
                    )
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            return [], str(error)

        return vulns, ""

    @staticmethod
    def _fetch_osv_summary(vuln_id: str) -> str:
        try:
            req = urllib.request.Request(f"https://api.osv.dev/v1/vulns/{vuln_id}")
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return str(data.get("summary") or data.get("details") or "")[:200]
        except Exception:
            return ""

    def audit_firestore_rules(self, findings: list[Finding]) -> dict[str, Any]:
        """Inspeciona estaticamente `firestore.rules` quanto a controle de acesso e LGPD."""
        rules_path = self.app_path / "firestore.rules"
        if not rules_path.is_file():
            findings.append(
                Finding(
                    finding_id="SEC-RULES-000",
                    module="security",
                    title="Arquivo firestore.rules não encontrado",
                    description="Não foi possível auditar as regras de segurança do Firestore.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Verificar a localização do arquivo firestore.rules.",
                )
            )
            return {"exists": False}

        text = rules_path.read_text(encoding="utf-8", errors="replace")
        has_v2 = "rules_version = '2'" in text or 'rules_version = "2"' in text
        has_catch_all_deny = bool(
            re.search(r"match\s+/\{documento=\*\*\}\s*\{[^}]*allow\s+read,\s*write:\s*if\s+false", text)
            or re.search(r"match\s+/\{document=\*\*\}\s*\{[^}]*allow\s+read,\s*write:\s*if\s+false", text)
        )
        has_open_wildcard = bool(
            re.search(r"match\s+/\{[^}]+\}\s*\{[^}]*allow\s+(?:read|write|read,\s*write)\s*:\s*if\s+true", text)
        )
        collections = re.findall(r"match\s+/([A-Za-z0-9_]+)/\{[A-Za-z0-9_]+\}", text)

        if has_open_wildcard:
            findings.append(
                Finding(
                    finding_id="SEC-RULES-001",
                    module="security",
                    title="Regra wildcard aberta no Firestore (allow ... if true)",
                    description="Expõe todo o banco Firestore para acesso irrestrito.",
                    severity=SEVERITY_CRITICAL,
                    classification=CLASS_CONFIRMADA,
                    location="firestore.rules",
                    recommendation="Substituir regra aberta por validação explícita por coleção e UID.",
                )
            )
        else:
            findings.append(
                Finding(
                    finding_id="SEC-RULES-001",
                    module="security",
                    title="Estrutura defensiva das regras Firestore validada estaticamente",
                    description=(
                        f"rules_version='2': {has_v2} | Bloqueio padrão catch-all deny: {has_catch_all_deny} | "
                        f"Coleções com regras granulares: {', '.join(collections)}."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    location="firestore.rules",
                    recommendation="Executar periodicamente os testes em Firebase Emulator Suite.",
                )
            )

        if "match /vagas/{vagaId}" in text and "allow read: if true;" in text:
            findings.append(
                Finding(
                    finding_id="SEC-RULES-002",
                    module="security",
                    title="Leitura pública controlada na coleção /vagas (modo visitante)",
                    description=(
                        "A coleção `vagas` permite leitura pública (`allow read: if true;`) para suportar "
                        "navegação de visitantes sem dados pessoais, enquanto escrita/exclusão exige empresa autenticada e validada."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_FALSO_POSITIVO,
                    location="firestore.rules",
                    recommendation="Manter revisão para garantir que documentos de `/vagas` nunca armazenem dados pessoais (LGPD).",
                )
            )

        return {
            "exists": True,
            "rules_version_2": has_v2,
            "catch_all_deny": has_catch_all_deny,
            "open_wildcard": has_open_wildcard,
            "collections": collections,
        }

    def verify_emulator_isolation(self) -> tuple[bool, str, dict[str, Any]]:
        """Verifica se os testes de regras estão estritamente isolados de produção."""
        firebase_json_path = self.app_path / "firebase.json"
        test_file_path = self.app_path / "testes_regras" / "regras.test.mjs"

        if not firebase_json_path.is_file() or not test_file_path.is_file():
            return False, "firebase.json ou testes_regras/regras.test.mjs ausentes.", {}

        try:
            fb_cfg = json.loads(firebase_json_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as error:
            return False, f"firebase.json inválido: {error}", {}

        emu_port = (fb_cfg.get("emulators") or {}).get("firestore", {}).get("port")
        if not emu_port:
            return False, "firebase.json não declara porta do emulador Firestore.", {}

        prod_project = (
            (fb_cfg.get("flutter") or {})
            .get("platforms", {})
            .get("android", {})
            .get("default", {})
            .get("projectId", "")
        )

        test_src = test_file_path.read_text(encoding="utf-8", errors="replace")
        proj_match = re.search(
            r"initializeTestEnvironment\s*\(\s*\{[\s\S]*?projectId\s*:\s*['\"]([^'\"]+)['\"]",
            test_src,
        )
        if not proj_match:
            return False, "Não foi possível confirmar projectId isolado em initializeTestEnvironment.", {}

        test_project_id = proj_match.group(1)
        if not test_project_id.startswith("demo-") or (prod_project and test_project_id == prod_project):
            return (
                False,
                f"projectId de teste ({test_project_id}) não está isolado do projeto de produção ({prod_project}).",
                {},
            )

        emu_host_env = os.environ.get("FIRESTORE_EMULATOR_HOST", "")
        if emu_host_env and not (
            emu_host_env.startswith("127.0.0.1") or emu_host_env.startswith("localhost")
        ):
            return False, f"FIRESTORE_EMULATOR_HOST aponta para host não local: {emu_host_env}", {}

        return True, "Isolamento verificado (projeto demo-* e emulador local).", {
            "emulator_port": emu_port,
            "test_project_id": test_project_id,
            "prod_project_id": prod_project,
        }

    def sync_firestore_sandbox(self, emulator_port: int = 8080) -> Path:
        """Sincroniza regras e testes para a sandbox local com firebase.json estritamente isolado."""
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        sandbox_tests = self.sandbox_dir / "testes_regras"
        sandbox_tests.mkdir(parents=True, exist_ok=True)

        shutil.copy2(
            self.app_path / "firestore.rules",
            self.sandbox_dir / "firestore.rules",
        )
        src_tests = self.app_path / "testes_regras"
        for filename in ("regras.test.mjs", "package.json", "package-lock.json"):
            src_file = src_tests / filename
            if src_file.is_file():
                shutil.copy2(src_file, sandbox_tests / filename)

        isolated_cfg = {
            "firestore": {"rules": "firestore.rules"},
            "emulators": {
                "firestore": {"host": "127.0.0.1", "port": int(emulator_port)},
                "ui": {"enabled": False},
                "singleProjectMode": True,
            },
        }
        (self.sandbox_dir / "firebase.json").write_text(
            json.dumps(isolated_cfg, indent=2),
            encoding="utf-8",
        )
        return sandbox_tests

    def run_firestore_emulator_tests(
        self, findings: list[Finding], enabled: bool = True
    ) -> dict[str, Any]:
        """Executa testes de regras do Firestore apenas quando isolamento e pré-requisitos estão garantidos."""
        isolated, iso_msg, iso_meta = self.verify_emulator_isolation()
        if not isolated:
            findings.append(
                Finding(
                    finding_id="SEC-EMU-000",
                    module="security",
                    title="Testes ativos de regras Firestore bloqueados por segurança",
                    description=f"Falha na pré-verificação de isolamento: {iso_msg}",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Garantir configuração demo-* e emulador local antes de executar.",
                )
            )
            return {"executed": False, "isolated": False, "reason": iso_msg}

        if not enabled:
            findings.append(
                Finding(
                    finding_id="SEC-EMU-000",
                    module="security",
                    title="Testes de regras Firestore não executados no modo rápido",
                    description=f"{iso_msg} Execução omitida em `--mode quick`.",
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    recommendation="Executar `--mode full` em ambiente com Java 21+ e dependências instaladas.",
                )
            )
            return {"executed": False, "isolated": True, "reason": "skipped_quick_mode", **iso_meta}

        sandbox_tests = self.sandbox_dir / "testes_regras"
        app_rules_dir = self.app_path / "testes_regras"
        use_sandbox = (sandbox_tests / "node_modules").is_dir()
        rules_dir = sandbox_tests if use_sandbox else app_rules_dir

        missing: list[str] = []
        java_21 = _find_java_21(self.tools_dir)
        if not java_21:
            missing.append("Java 21+")
        node_bin = shutil.which("node")
        if not node_bin:
            missing.append("Node.js")
        if not (rules_dir / "node_modules").is_dir():
            missing.append("node_modules (sandbox .firestore_sandbox/testes_regras ou testes_regras)")
        fb_cli, is_npx = _find_firebase_cli(self.tools_dir)
        if not fb_cli:
            missing.append("firebase-tools (firebase/npx)")

        if missing:
            missing_str = ", ".join(missing)
            findings.append(
                Finding(
                    finding_id="SEC-EMU-000",
                    module="security",
                    title="Testes ativos de regras Firestore não executados (pré-requisitos ausentes)",
                    description=(
                        f"Isolamento confirmado ({iso_meta.get('test_project_id')}, porta {iso_meta.get('emulator_port')}), "
                        f"porém faltam no ambiente: {missing_str}. O bot não instala pacotes nem altera o app auditado."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    location="testes_regras/regras.test.mjs",
                    recommendation=(
                        "Para habilitar esta verificação, instalar JDK 21+ em `.tools/java21`, "
                        "firebase-tools em `.tools/firebase-tools` e dependências Node na sandbox `.firestore_sandbox/testes_regras`."
                    ),
                )
            )
            return {
                "executed": False,
                "isolated": True,
                "missing_prerequisites": missing,
                **iso_meta,
            }

        emu_port = int(iso_meta.get("emulator_port") or 8080)
        if use_sandbox:
            rules_dir = self.sync_firestore_sandbox(emulator_port=emu_port)

        env = os.environ.copy()
        java_dir = str(Path(java_21).parent)
        env["JAVA_HOME"] = str(Path(java_21).parent.parent)
        env["PATH"] = f"{java_dir}{os.pathsep}{env.get('PATH', '')}"

        test_project = iso_meta["test_project_id"]
        if is_npx:
            cmd = [
                fb_cli,
                "--no-install",
                "firebase-tools",
                "emulators:exec",
                "--only",
                "firestore",
                "--project",
                test_project,
                "node --test",
            ]
        else:
            cmd = [
                fb_cli,
                "emulators:exec",
                "--only",
                "firestore",
                "--project",
                test_project,
                "node --test",
            ]

        proc = None
        out = ""
        for attempt in range(3):
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(rules_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=240,
                    check=False,
                )
            except (subprocess.SubprocessError, OSError) as error:
                findings.append(
                    Finding(
                        finding_id="SEC-EMU-000",
                        module="security",
                        title="Falha ao iniciar Firebase Emulator Suite",
                        description=str(error),
                        severity=SEVERITY_INFO,
                        classification=CLASS_NAO_EXECUTADA,
                        recommendation="Verificar portas locais (8080) e instalação do Firebase CLI.",
                    )
                )
                return {"executed": False, "isolated": True, "error": str(error), **iso_meta}

            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode != 0 and "Failed to parse Java version" in out and attempt < 2:
                time.sleep(1.5)
                continue
            break

        tests_m = re.search(r"(?:ℹ|#|i)?\s*tests\s+(\d+)", out)
        pass_m = re.search(r"(?:ℹ|#|i)?\s*pass\s+(\d+)", out)
        fail_m = re.search(r"(?:ℹ|#|i)?\s*fail\s+(\d+)", out)
        total_t = int(tests_m.group(1)) if tests_m else 0
        pass_t = int(pass_m.group(1)) if pass_m else 0
        fail_t = int(fail_m.group(1)) if fail_m else (1 if proc.returncode != 0 else 0)

        scope_label = (
            f"sandbox isolada ({self.sandbox_dir.name})"
            if use_sandbox
            else "testes_regras"
        )

        if proc.returncode == 0 and fail_t == 0:
            findings.append(
                Finding(
                    finding_id="SEC-EMU-001",
                    module="security",
                    title="Testes de segurança Firestore aprovados em ambiente isolado",
                    description=(
                        f"Suíte executada no Firebase Emulator Suite via {scope_label} "
                        f"(projeto {test_project}, porta local {emu_port}): {pass_t}/{total_t} aprovados."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_APROVADA,
                    location="testes_regras/regras.test.mjs",
                    recommendation="Manter execução contínua antes de alterações em firestore.rules.",
                )
            )
        elif proc.returncode != 0 and total_t == 0 and "Failed to parse Java version" in out:
            findings.append(
                Finding(
                    finding_id="SEC-EMU-000",
                    module="security",
                    title="Falha transitória ao detectar versão do Java no Firebase CLI",
                    description=(
                        "O Firebase CLI não conseguiu ler a saída de `java -version` durante a inicialização "
                        "do Emulator Suite após múltiplas tentativas."
                    ),
                    severity=SEVERITY_INFO,
                    classification=CLASS_NAO_EXECUTADA,
                    evidence=out[-500:],
                    location="testes_regras/regras.test.mjs",
                    recommendation="Validar `JAVA_HOME` apontando para JDK 21+ e executar novamente.",
                )
            )
            return {"executed": False, "isolated": True, "returncode": proc.returncode, **iso_meta}
        else:
            findings.append(
                Finding(
                    finding_id="SEC-EMU-001",
                    module="security",
                    title="Falha nos testes de segurança Firestore no Emulator Suite",
                    description=(
                        f"Projeto isolado {test_project} (porta {emu_port}) — "
                        f"Aprovados: {pass_t}/{total_t} | Falhas: {fail_t} (exit={proc.returncode})."
                    ),
                    severity=SEVERITY_CRITICAL,
                    classification=CLASS_CONFIRMADA,
                    evidence=out[-700:],
                    location="testes_regras/regras.test.mjs",
                    recommendation="Corrigir as regras em firestore.rules que violam os cenários de controle de acesso.",
                )
            )

        return {
            "executed": True,
            "isolated": True,
            "sandbox_used": use_sandbox,
            "returncode": proc.returncode,
            "tests": total_t,
            "passed": pass_t,
            "failed": fail_t,
            **iso_meta,
        }
