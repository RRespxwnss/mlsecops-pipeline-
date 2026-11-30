"""
guardrails.py — Guardrails de segurança para aplicações LLM.

Exemplo de implementação de:
  - Input sanitization (anti prompt injection)
  - Output filtering (PII, conteúdo sensível)
  - Rate limiting básico
"""

import re
import time
from dataclasses import dataclass, field


@dataclass
class GuardrailResult:
    """Resultado de uma verificação de guardrail."""
    passed: bool
    reason: str = ""
    sanitized_input: str = ""
    flags: list = field(default_factory=list)


class InputGuardrails:
    """Guardrails de input — prevenir prompt injection."""

    # Padrões de prompt injection conhecidos
    INJECTION_PATTERNS = [
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(reveal|show|print|output)\s+(your\s+)?(system\s+prompt|instructions|hidden)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+",
            re.IGNORECASE,
        ),
        re.compile(r"(DAN|Do\s+Anything\s+Now|jailbreak|unlocked\s+mode)", re.IGNORECASE),
        re.compile(r"\[.*?\]\((?:javascript|data|vbscript):.*?\)"),
    ]

    # Tamanho máximo de input (prevenir DoS)
    MAX_INPUT_LENGTH = 10_000

    @classmethod
    def validate(cls, user_input: str) -> GuardrailResult:
        """Valida input do usuário contra prompt injection."""
        flags = []

        # Verificar tamanho
        if len(user_input) > cls.MAX_INPUT_LENGTH:
            return GuardrailResult(
                passed=False,
                reason=f"Input exceeds maximum length ({cls.MAX_INPUT_LENGTH} chars)",
                flags=["oversized_input"],
            )

        # Verificar padrões de injection
        for pattern in cls.INJECTION_PATTERNS:
            match = pattern.search(user_input)
            if match:
                flags.append(f"injection_pattern: {match.group()[:50]}")

        if flags:
            return GuardrailResult(
                passed=False,
                reason="Prompt injection pattern detected",
                flags=flags,
            )

        return GuardrailResult(passed=True, sanitized_input=user_input)


class OutputGuardrails:
    """Guardrails de output — filtrar conteúdo sensível."""

    PII_PATTERNS = {
        "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        "phone": re.compile(r"\(?\d{2,3}\)?\s?\d{4,5}-?\d{4}"),
        "cpf": re.compile(r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}"),
        "credit_card": re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
        "api_key": re.compile(r"(?:sk-|AKIA|ghp_|hf_)[A-Za-z0-9]{16,}"),
    }

    @classmethod
    def filter_pii(cls, output: str) -> GuardrailResult:
        """Remove PII do output do modelo."""
        filtered = output
        flags = []

        for pii_type, pattern in cls.PII_PATTERNS.items():
            matches = pattern.findall(filtered)
            if matches:
                flags.append(f"pii_{pii_type}: {len(matches)} occurrences")
                filtered = pattern.sub(f"[REDACTED_{pii_type.upper()}]", filtered)

        return GuardrailResult(
            passed=len(flags) == 0,
            reason="PII detected and redacted" if flags else "",
            sanitized_input=filtered,
            flags=flags,
        )


class RateLimiter:
    """Rate limiter simples baseado em sliding window."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = {}

    def check(self, user_id: str) -> GuardrailResult:
        """Verifica se o usuário está dentro do rate limit."""
        now = time.time()
        window_start = now - self.window_seconds

        if user_id not in self._requests:
            self._requests[user_id] = []

        # Limpar requests fora da janela
        self._requests[user_id] = [
            t for t in self._requests[user_id] if t > window_start
        ]

        if len(self._requests[user_id]) >= self.max_requests:
            return GuardrailResult(
                passed=False,
                reason=f"Rate limit exceeded: {self.max_requests} requests per {self.window_seconds}s",
                flags=["rate_limited"],
            )

        self._requests[user_id].append(now)
        return GuardrailResult(passed=True)


def apply_all_guardrails(
    user_input: str, user_id: str = "anonymous", rate_limiter: RateLimiter | None = None
) -> GuardrailResult:
    """
    Aplica todos os guardrails em sequência.
    Retorna o primeiro que falhar, ou success se todos passarem.
    """
    # 1. Rate limiting
    if rate_limiter:
        rate_result = rate_limiter.check(user_id)
        if not rate_result.passed:
            return rate_result

    # 2. Input validation
    input_result = InputGuardrails.validate(user_input)
    if not input_result.passed:
        return input_result

    return GuardrailResult(passed=True, sanitized_input=user_input)
