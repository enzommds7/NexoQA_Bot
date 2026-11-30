"""Sanitização de dados pessoais, tokens e credenciais para logs e relatórios."""

from __future__ import annotations

import re
from typing import Any


_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_PHONE_BR_RE = re.compile(
    r"(?<!\d)(?:\+?55\s*)?(?:\(\d{2}\)|\b\d{2})\s*(?:9\d{4}|\d{4})[-\s]?\d{4}\b"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_BEARER_RE = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|senha|secret|client_secret|private_key|"
    r"api_key|apikey|access_token|refresh_token|id_token|idtoken|"
    r"authorization|cookie|set-cookie|session_id|token)"
    r"(\s*[:=]\s*)([\"']?)([^\s\"',;&}]{4,})\3"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|idToken|"
    r"api_key|apikey|key|secret|password|senha)=)([^&\s\"']+)"
)
_GCP_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)


def mask_secret(value: str, visible_prefix: int = 6, visible_suffix: int = 4) -> str:
    """Mascara um valor sensível preservando apenas prefixo e sufixo curtos."""
    if not value:
        return "[REDIGIDO]"
    if len(value) <= visible_prefix + visible_suffix + 2:
        return "[REDIGIDO]"
    return f"{value[:visible_prefix]}...{value[-visible_suffix:]}"


def sanitize_text(text: str) -> str:
    """Remove dados pessoais, tokens e credenciais de textos de log e relatório."""
    if not text:
        return text

    sanitized = _PRIVATE_KEY_BLOCK_RE.sub(
        "[CHAVE_PRIVADA_REMOVIDA]",
        text,
    )
    sanitized = _BEARER_RE.sub("Bearer [TOKEN_REMOVIDO]", sanitized)
    sanitized = _JWT_RE.sub("[JWT_REMOVIDO]", sanitized)
    sanitized = _QUERY_SECRET_RE.sub(r"\1[REDIGIDO]", sanitized)
    sanitized = _KV_SECRET_RE.sub(r"\1\2[REDIGIDO]", sanitized)
    sanitized = _EMAIL_RE.sub("[EMAIL_REMOVIDO]", sanitized)
    sanitized = _CPF_RE.sub("[CPF_REMOVIDO]", sanitized)
    sanitized = _PHONE_BR_RE.sub("[TELEFONE_REMOVIDO]", sanitized)
    return sanitized


def sanitize_dict(obj: Any) -> Any:
    """Aplica sanitização recursivamente em dicionários, listas e strings."""
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, list):
        return [sanitize_dict(item) for item in obj]
    if isinstance(obj, tuple):
        return [sanitize_dict(item) for item in obj]
    if isinstance(obj, dict):
        return {
            key: sanitize_dict(value)
            for key, value in obj.items()
        }
    return obj
