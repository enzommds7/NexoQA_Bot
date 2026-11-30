"""Executor dos testes automatizados de interface do Nexo QA Bot."""

from __future__ import annotations

import time
from typing import Callable

from engine.android import AndroidController
from engine.result import TestResult


class TestRunner:
    """Executa casos de teste sequencialmente verificando foco do app alvo."""

    def __init__(
        self,
        android: AndroidController,
        on_test_complete: Callable[[TestResult], None] | None = None,
    ):
        self.android = android
        self.tests: list[Callable[[AndroidController], TestResult]] = []
        self.results: list[TestResult] = []
        self.on_test_complete = on_test_complete
        self.total_duration: float = 0.0

    def add_test(self, test: Callable[[AndroidController], TestResult]) -> None:
        self.tests.append(test)

    def run(self) -> list[TestResult]:
        self.results = []
        suite_start = time.monotonic()

        print(f"\n[RUNNER] Executando {len(self.tests)} testes...")

        for test in self.tests:
            start = time.monotonic()

            try:
                if not self.android.ensure_app_foreground():
                    result = TestResult(
                        test_id=test.__name__,
                        name=test.__name__,
                        status="INCONCLUSIVO",
                        description=(
                            f"Aplicativo alvo ({self.android.package_name}) "
                            "nao esta em primeiro plano."
                        ),
                        duration=round(time.monotonic() - start, 2),
                        evidence="",
                    )
                    print(f"[INCONCLUSIVO] {result.description}")
                else:
                    result = test(self.android)

            except Exception as error:
                result = TestResult(
                    test_id=test.__name__,
                    name=test.__name__,
                    status="INCONCLUSIVO",
                    description=str(error),
                    duration=round(time.monotonic() - start, 2),
                    evidence="",
                )
                print(f"[ERRO] {error}")

            self.results.append(result)

            if self.on_test_complete is not None:
                try:
                    self.on_test_complete(result)
                except Exception as cb_error:
                    print(f"[WARN] Callback pos-teste falhou: {cb_error}")

        self.total_duration = round(time.monotonic() - suite_start, 2)
        return self.results

    def summary(self) -> None:
        total = len(self.results)
        passed = sum(r.status == "PASS" for r in self.results)
        failed = sum(r.status == "FAIL" for r in self.results)
        inconclusive = sum(r.status == "INCONCLUSIVO" for r in self.results)
        rate = (passed / total * 100) if total else 0

        print("\n" + "=" * 40)
        print("        RESUMO DA AUDITORIA UI")
        print("=" * 40)
        print(f"Total: {total}")
        print(f"Aprovados: {passed}")
        print(f"Reprovados: {failed}")
        print(f"Inconclusivos: {inconclusive}")
        print(f"Taxa de aprovacao: {rate:.2f}%")
        print(f"Duracao UI: {self.total_duration:.2f}s")
