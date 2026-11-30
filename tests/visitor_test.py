
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_visitor_navigation(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-008"
    name = "Navegacao de visitante"

    print(f"\n[TEST] {test_id} - {name}")

    status = "INCONCLUSIVO"
    description = "Nao foi possivel preparar a sessao."

    if android.ensure_logged_out():

        print("[CHECK] Modo visitante confirmado.")

        android.click_by_text("Todas")

        time.sleep(2)

        elements = android.get_elements()

        jobs = [
            element for element in elements
            if element["clickable"]
            and element["enabled"]
            and "Aceitando candidaturas" in element["description"]
        ]

        if not jobs:

            description = "Nenhuma vaga disponivel."

        else:

            job = jobs[0]["description"]
            job_name = job.splitlines()[0]

            print(f"[JOB] Vaga selecionada: {job_name}")

            if android.click_by_text(job):

                if android.wait_for_text("Candidatar-se"):

                    print("[CHECK] Detalhes acessiveis ao visitante.")

                    android.back()

                    time.sleep(2)

                    if (
                        android.go_to_home()
                        and android.wait_for_text("Entrar", timeout=5)
                        and not android.is_logged_in()
                    ):

                        status = "PASS"
                        description = "Navegacao de visitante validada."

                    else:

                        description = "Retorno ao modo visitante nao confirmado."

                else:

                    description = "Detalhes da vaga nao identificados."

            else:

                description = "Nao foi possivel abrir a vaga."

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
