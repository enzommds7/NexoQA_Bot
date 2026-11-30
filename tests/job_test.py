
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_job_details(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-003"
    name = "Abertura dos detalhes de uma vaga"

    print(f"\n[TEST] {test_id} - {name}")

    status = "INCONCLUSIVO"
    description = "Tela inicial nao localizada."

    if android.go_to_home():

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

            description = "Nenhuma vaga disponivel encontrada."

        else:

            job = jobs[0]["description"]

            job_name = job.split("\n")[0]

            print(f"[JOB] Vaga selecionada: {job_name}")

            if android.click_by_text(job):

                if android.wait_for_text("Candidatar-se"):

                    status = "PASS"
                    description = f"Detalhes da vaga {job_name} identificados."

                else:

                    status = "INCONCLUSIVO"
                    description = "Nao foi possivel confirmar a tela de detalhes."

            else:

                description = "Nao foi possivel clicar na vaga."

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
