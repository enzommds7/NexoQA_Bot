"""Modelo de resultado para testes automatizados de interface."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class TestResult:
    """Resultado individual de um caso de teste funcional."""

    test_id: str
    name: str
    status: str
    description: str
    duration: float
    evidence: str

    timestamp: str = field(
        default_factory=lambda: datetime.now().isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Converte o resultado em dicionário serializável."""
        return asdict(self)
