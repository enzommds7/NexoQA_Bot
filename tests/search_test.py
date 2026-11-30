
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_job_search(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-004"
    name = "Pesquisa de vagas"
    query = "soldador"

    print(f"\n[TEST] {test_id} - {name}")

    status = "INCONCLUSIVO"
    description = "Tela inicial nao localizada."

    if android.go_to_home():

        android.click_by_text("Todas")

        if android.click_input():

            android.clear_input()
            android.type_text(query)

            print(f"[SEARCH] Pesquisando: {query}")

            time.sleep(3)

            elements = android.get_elements()

            jobs = [
                element["description"]
                for element in elements
                if element["clickable"]
                and any(
                    state in element["description"]
                    for state in [
                        "Aceitando candidaturas",
                        "Aguardando cursos",
                        "Lotada"
                    ]
                )
            ]

            print(f"[SEARCH] {len(jobs)} vagas visiveis.")

            for job in jobs:
                print(f"[JOB] {job.splitlines()[0]}")

            if not jobs:
                description = "Nenhuma vaga visivel encontrada."

            elif all(
                query.casefold() in job.splitlines()[0].casefold()
                for job in jobs
            ):
                status = "PASS"
                description = (
                    f"{len(jobs)} vagas correspondem "
                    f"a pesquisa '{query}'."
                )

            else:
                status = "FAIL"
                description = "Vagas inconsistentes com a pesquisa."

        else:
            description = "Campo de pesquisa nao localizado."

    evidence = android.screenshot(
        f"{test_id}_{status.lower()}.png"
    )

    if android.go_to_home() and android.click_input():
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
