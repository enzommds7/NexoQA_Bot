
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_required_fields(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-006"
    name = "Validacao de campos obrigatorios"

    print(f"\n[TEST] {test_id} - {name}")

    status = "INCONCLUSIVO"
    description = "Nao foi possivel preparar a sessao."

    if android.ensure_logged_out():

        if android.click_by_text("Entrar"):

            if android.wait_for_text("Mostrar senha"):

                elements = android.get_elements()

                inputs = [
                    element for element in elements
                    if element["class"] == "android.widget.EditText"
                    and element["enabled"]
                ]

                if len(inputs) < 2:

                    description = "Campos de login nao identificados."

                elif any(element["text"] for element in inputs):

                    description = "Campos nao confirmados como vazios."

                elif android.click_by_text("Entrar"):

                    print("[VALIDATION] Verificando campos vazios...")

                    email_error = android.wait_for_text(
                        "Informe seu e-mail.",
                        timeout=8
                    )

                    password_error = android.wait_for_text(
                        "Informe sua senha.",
                        timeout=8
                    )

                    print(f"[CHECK] Validacao de e-mail: {email_error}")
                    print(f"[CHECK] Validacao de senha: {password_error}")

                    if email_error and password_error:

                        status = "PASS"
                        description = "Campos obrigatorios validados."

                    else:

                        status = "FAIL"
                        description = "Mensagens de validacao ausentes."

                else:

                    description = "Botao de login nao localizado."

            else:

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
