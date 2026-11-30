
import time

from engine.android import AndroidController
from engine.result import TestResult


def test_job_filter(android: AndroidController) -> TestResult:

    start = time.monotonic()

    test_id = "QA-002"
    name = "Filtro de vagas por area"
    target = "Construção Civil"

    print(f"\n[TEST] {test_id} - {name}")

    if not android.go_to_home():
        status = "INCONCLUSIVO"
        description = "Tela inicial nao localizada."

    elif not android.click_by_text(target):
        status = "INCONCLUSIVO"
        description = "Filtro nao localizado ou nao clicavel."

    else:
        time.sleep(2)

        elements = android.get_elements()

        selected = any(
            (element["text"] or element["description"]) == target
            and (element["selected"] or element["checked"])
            for element in elements
        )

        if selected:
            status = "PASS"
            description = "Selecao do filtro confirmada."

        else:
            status = "INCONCLUSIVO"
            description = "Nao foi possivel confirmar a selecao."

    evidence = android.screenshot(
        f"{test_id}_{status.lower()}.png"
    )

    duration = round(time.monotonic() - start, 2)

    android.click_by_text("Todas") if android.go_to_home() else None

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
