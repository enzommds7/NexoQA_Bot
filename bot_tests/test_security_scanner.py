"""Testes unitários para SecurityScanner."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from engine.models import (
    CLASS_APROVADA,
    CLASS_CONFIRMADA,
    CLASS_FALSO_POSITIVO,
    CLASS_NAO_EXECUTADA,
)
from engine.security_scanner import (
    SecurityScanner,
    _find_firebase_cli,
    parse_npm_lock,
    parse_pubspec_lock,
)


class TestSecurityScanner(unittest.TestCase):
    def test_parse_lockfiles(self) -> None:
        pub_lock = """
packages:
  cloud_firestore:
    dependency: "direct main"
    source: hosted
    version: "7.1.0"
  flutter:
    dependency: "direct main"
    source: sdk
    version: "0.0.0"
"""
        pkgs = parse_pubspec_lock(pub_lock)
        self.assertEqual(len(pkgs), 1)
        self.assertEqual(pkgs[0]["name"], "cloud_firestore")
        self.assertEqual(pkgs[0]["version"], "7.1.0")

        npm_lock = json.dumps(
            {
                "packages": {
                    "": {"name": "root"},
                    "node_modules/firebase": {"version": "11.10.0", "dev": True},
                }
            }
        )
        npms = parse_npm_lock(npm_lock)
        self.assertEqual(len(npms), 1)
        self.assertEqual(npms[0]["name"], "firebase")

    def test_firebase_public_key_and_launcher_classified_as_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            fake_fb_key = "AIza" + "0" * 31 + "TEST"
            (root / "lib" / "firebase_options.dart").write_text(
                f"const apiKey = '{fake_fb_key}';\n",
                encoding="utf-8",
            )
            manifest_dir = root / "android" / "app" / "src" / "main"
            manifest_dir.mkdir(parents=True)
            (manifest_dir / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:label="app">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>""",
                encoding="utf-8",
            )

            scanner = SecurityScanner(root, "br.univali.nexofuture.nexo_future_app")
            findings = []
            scanner.audit_android_config(findings)
            scanner.scan_secrets(findings)

            fb_fp = [f for f in findings if f.finding_id.startswith("SEC-FBKEY-")]
            self.assertEqual(len(fb_fp), 1)
            self.assertEqual(fb_fp[0].classification, CLASS_FALSO_POSITIVO)

            launcher_fp = [f for f in findings if f.finding_id == "SEC-AND-005"]
            self.assertEqual(len(launcher_fp), 1)
            self.assertEqual(launcher_fp[0].classification, CLASS_FALSO_POSITIVO)

    def test_isolation_blocks_production_project_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "firebase.json").write_text(
                json.dumps(
                    {
                        "flutter": {"platforms": {"android": {"default": {"projectId": "nexo-future"}}}},
                        "emulators": {"firestore": {"port": 8080}},
                    }
                ),
                encoding="utf-8",
            )
            (root / "testes_regras").mkdir()
            (root / "testes_regras" / "regras.test.mjs").write_text(
                "initializeTestEnvironment({ projectId: 'nexo-future' });",
                encoding="utf-8",
            )
            scanner = SecurityScanner(root, "br.univali.nexofuture.nexo_future_app")
            isolated, msg, _ = scanner.verify_emulator_isolation()
            self.assertFalse(isolated)
            self.assertIn("isolado", msg)

    def test_missing_emulator_prereqs_records_not_executed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "firebase.json").write_text(
                json.dumps({"emulators": {"firestore": {"port": 8080}}}),
                encoding="utf-8",
            )
            (root / "testes_regras").mkdir()
            (root / "testes_regras" / "regras.test.mjs").write_text(
                "initializeTestEnvironment({ projectId: 'demo-nexo-future' });",
                encoding="utf-8",
            )
            scanner = SecurityScanner(
                root,
                "br.univali.nexofuture.nexo_future_app",
                tools_dir=root / ".tools_empty",
                sandbox_dir=root / ".sandbox_empty",
            )
            findings = []
            with patch("engine.security_scanner._find_java_21", return_value=None):
                meta = scanner.run_firestore_emulator_tests(findings, enabled=True)
            self.assertFalse(meta["executed"])
            self.assertTrue(meta["isolated"])
            self.assertEqual(findings[0].classification, CLASS_NAO_EXECUTADA)

    def test_sync_firestore_sandbox_strips_production_project_and_finds_local_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            (app / "testes_regras").mkdir(parents=True)
            (app / "firestore.rules").write_text("rules_version = '2';", encoding="utf-8")
            (app / "testes_regras" / "regras.test.mjs").write_text(
                "initializeTestEnvironment({ projectId: 'demo-nexo-future' });",
                encoding="utf-8",
            )
            (app / "testes_regras" / "package.json").write_text("{}", encoding="utf-8")

            tools = root / ".tools"
            bin_dir = tools / "firebase-tools" / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            fb_cmd = bin_dir / "firebase.cmd"
            fb_cmd.write_text("@echo off\n", encoding="utf-8")
            cli_path, is_npx = _find_firebase_cli(tools)
            self.assertEqual(cli_path, str(fb_cmd))
            self.assertFalse(is_npx)

            sandbox = root / ".firestore_sandbox"
            scanner = SecurityScanner(
                app,
                "br.univali.nexofuture.nexo_future_app",
                tools_dir=tools,
                sandbox_dir=sandbox,
            )
            scanner.sync_firestore_sandbox(emulator_port=8080)
            fb_cfg = json.loads((sandbox / "firebase.json").read_text(encoding="utf-8"))
            self.assertEqual(fb_cfg["emulators"]["firestore"]["host"], "127.0.0.1")
            self.assertEqual(fb_cfg["emulators"]["firestore"]["port"], 8080)
            self.assertNotIn("flutter", fb_cfg)
            self.assertTrue((sandbox / "testes_regras" / "regras.test.mjs").is_file())

    def test_real_secret_is_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            fake_token = "ghp_" + "a" * 36
            (root / "lib" / "bad.dart").write_text(
                f'const k = "{fake_token}";\n',
                encoding="utf-8",
            )
            scanner = SecurityScanner(root, "br.univali.nexofuture.nexo_future_app")
            findings = []
            scanner.scan_secrets(findings)
            confirmed = [f for f in findings if f.classification == CLASS_CONFIRMADA]
            self.assertEqual(len(confirmed), 1)


if __name__ == "__main__":
    unittest.main()
