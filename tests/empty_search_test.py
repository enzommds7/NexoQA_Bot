
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_empty_search(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-005"
    name = "Pesquisa sem resultados"
    query = "zzznexoqa987654"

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

            names = [
                element["text"] or element["description"]
                for element in elements
            ]

            jobs = [
                name for name in names
                if any(
                    state in name
                    for state in [
                        "Aceitando candidaturas",
                        "Aguardando cursos",
                        "Lotada"
                    ]
                )
            ]

            empty_message = any(
                "nenhuma vaga" in name.casefold()
                or "sem resultados" in name.casefold()
                for name in names
            )

            if jobs:
                status = "FAIL"
                description = "Pesquisa inexistente retornou vagas."

            elif empty_message:
                status = "PASS"
                description = "Mensagem de pesquisa vazia identificada."

            else:
                description = "Sem vagas, mas mensagem nao identificada."

            print(f"[SEARCH] Vagas encontradas: {len(jobs)}")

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
