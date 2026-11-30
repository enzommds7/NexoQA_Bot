
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_login_screen(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-001"
    name = "Abertura da tela de login"

    print(f"\n[TEST] {test_id} - {name}")

    if not android.ensure_logged_out():
        status = "INCONCLUSIVO"
        description = "Nao foi possivel preparar a sessao."

    elif not android.click_by_text("Entrar"):
        status = "FAIL"
        description = "Botao Entrar nao encontrado."

    elif android.wait_for_text("Mostrar senha"):
        status = "PASS"
        description = "Tela de login identificada."

    else:
        status = "FAIL"
        description = "Tela de login nao identificada."

    evidence = android.screenshot(
        f"{test_id}_{status.lower()}.png"
    )

    duration = round(time.monotonic() - start, 2)

    print(f"[{status}] {description}")
    print(f"[TIME] {duration}s")

    return TestResult(
        test_id=test_id,
        name=name,
        status=status,
        description=description,
        duration=duration,
        evidence=str(evidence)
    )
