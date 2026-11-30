
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_password_visibility(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-007"
    name = "Visibilidade da senha"
    password = "NexoQA123"

    print(f"\n[TEST] {test_id} - {name}")

    status = "INCONCLUSIVO"
    description = "Nao foi possivel preparar o teste."

    if (
        android.ensure_logged_out()
        and android.click_by_text("Entrar")
        and android.wait_for_text("Mostrar senha")
    ):

        if android.click_input_by_index(1):

            android.clear_input()
            android.type_text(password)
            android.back()

            elements = android.get_elements()

            hidden = any(
                element["password"]
                for element in elements
                if element["class"] == "android.widget.EditText"
            )

            print(f"[CHECK] Senha inicialmente oculta: {hidden}")

            if android.click_by_text("Mostrar senha"):

                visible = android.wait_for_text("Esconder senha")
               
                print(f"[DEBUG] Botao Ocultar senha: {visible}")

                for element in android.get_elements():
                    if element["clickable"]:
                        print(
                            "[DEBUG]",
                            element["description"]
                        )
                elements = android.get_elements()

                text_visible = any(
                    element["text"] == password
                    and not element["password"]
                    for element in elements
                    if element["class"] == "android.widget.EditText"
                )

                print(f"[CHECK] Texto visivel: {text_visible}")

                if visible and android.click_by_text("Esconder senha"):

                    restored = android.wait_for_text("Mostrar senha")

                    elements = android.get_elements()

                    hidden_again = any(
                        element["password"]
                        for element in elements
                        if element["class"] == "android.widget.EditText"
                    )

                    print(f"[CHECK] Senha novamente oculta: {hidden_again}")

                    if hidden and text_visible and restored and hidden_again:

                        status = "PASS"
                        description = "Visibilidade da senha validada."

                    else:

                        description = "Nao foi possivel confirmar todos os estados."

    evidence = android.screenshot(
        f"{test_id}_{status.lower()}.png"
    )

    if android.click_input_by_index(1):
        android.clear_input()
        android.back()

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
