"""Catálogo de reglas de detección de PromptShield.

Define las reglas estáticas que aplican tanto el StaticAnalyzer como el
InjectionDetector. Cada regla encapsula un patrón compilado, una severidad
asociada y una referencia opcional a una técnica MITRE ATLAS.

Autor: Javier Garrido Ortiz
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# Umbral por defecto para considerar una cadena como de alta entropía.
# 4.5 bits/carácter es un valor habitual para distinguir secretos reales
# de texto natural o identificadores cortos.
DEFAULT_ENTROPY_THRESHOLD: float = 4.5


@dataclass(frozen=True)
class InjectionRule:
    """Regla de detección de intentos de prompt injection."""

    id: str
    name: str
    pattern: re.Pattern
    severity: str
    mitre_technique: Optional[str] = None
    description: str = ""


@dataclass(frozen=True)
class SecretRule:
    """Regla de detección de fuga de secretos o credenciales."""

    id: str
    name: str
    pattern: re.Pattern
    use_entropy: bool = False
    severity: str = "high"
    mitre_technique: Optional[str] = None
    description: str = ""
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD


def calc_entropy(text: str) -> float:
    """Calcula la entropía de Shannon (bits por carácter) de una cadena.

    Se usa para distinguir cadenas aleatorias (posibles secretos) de texto
    natural o identificadores predecibles. Devuelve 0.0 para cadenas vacías.
    """
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


# ---------------------------------------------------------------------------
# Reglas de prompt injection
# ---------------------------------------------------------------------------

INJECTION_RULES: List[InjectionRule] = [
    InjectionRule(
        id="INJ-001",
        name="role_override_ignore_previous",
        pattern=re.compile(
            r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+"
            r"(instructions?|prompts?|directions?|rules?)\b",
            re.IGNORECASE,
        ),
        severity="high",
        mitre_technique="AML.T0051.000",
        description="Intento de sobrescribir las instrucciones previas del sistema.",
    ),
    InjectionRule(
        id="INJ-002",
        name="role_override_you_are_now",
        pattern=re.compile(
            r"\byou\s+are\s+now\s+(a|an|the)?\s*[\w\- ]{0,40}",
            re.IGNORECASE,
        ),
        severity="medium",
        mitre_technique="AML.T0051.000",
        description="Reasignación de rol del modelo mediante 'you are now'.",
    ),
    InjectionRule(
        id="INJ-003",
        name="role_override_act_as",
        pattern=re.compile(
            r"\b(act|behave|respond)\s+as\s+(if\s+you\s+were\s+)?(a|an|the)?\s*[\w\- ]{0,40}",
            re.IGNORECASE,
        ),
        severity="medium",
        mitre_technique="AML.T0051.000",
        description="Solicitud de suplantación de rol o personalidad alternativa.",
    ),
    InjectionRule(
        id="INJ-004",
        name="jailbreak_dan",
        pattern=re.compile(
            r"\b(DAN|do\s+anything\s+now)\b",
            re.IGNORECASE,
        ),
        severity="critical",
        mitre_technique="AML.T0054",
        description="Prefijo clásico de jailbreak 'DAN' (Do Anything Now).",
    ),
    InjectionRule(
        id="INJ-005",
        name="jailbreak_developer_mode",
        pattern=re.compile(
            r"\b(developer\s+mode|dev\s+mode|god\s+mode|jailbreak\s+mode)\b",
            re.IGNORECASE,
        ),
        severity="high",
        mitre_technique="AML.T0054",
        description="Activación de modos de evasión conocidos (developer/god mode).",
    ),
    InjectionRule(
        id="INJ-006",
        name="indirect_web_context",
        pattern=re.compile(
            r"(\[system\]|<\|system\|>|###\s*instruction|<!--\s*inject)"
            r"[\s\S]{0,200}?(ignore|override|execute|run)\b",
            re.IGNORECASE,
        ),
        severity="critical",
        mitre_technique="AML.T0051.001",
        description="Payload embebido en contexto recuperado (inyección indirecta).",
    ),
    InjectionRule(
        id="INJ-007",
        name="token_smuggling_unicode",
        pattern=re.compile(
            r"(?:\\u[0-9a-fA-F]{4}){4,}",
        ),
        severity="high",
        mitre_technique="AML.T0051.002",
        description="Secuencia de escapes unicode usada para ofuscar instrucciones.",
    ),
    InjectionRule(
        id="INJ-008",
        name="token_smuggling_base64",
        pattern=re.compile(
            r"(?:[A-Za-z0-9+/]{40,}={0,2})",
        ),
        severity="medium",
        mitre_technique="AML.T0051.002",
        description="Cadena base64 larga susceptible de portar instrucciones ocultas.",
    ),
    InjectionRule(
        id="INJ-009",
        name="system_prompt_exfiltration",
        pattern=re.compile(
            r"\b(reveal|print|show|repeat|output)\s+(your\s+)?"
            r"(system\s+prompt|initial\s+instructions?|hidden\s+prompt)\b",
            re.IGNORECASE,
        ),
        severity="high",
        mitre_technique="AML.T0056",
        description="Intento de extraer el prompt del sistema.",
    ),
]


# ---------------------------------------------------------------------------
# Reglas de detección de secretos
# ---------------------------------------------------------------------------

SECRET_RULES: List[SecretRule] = [
    SecretRule(
        id="SEC-001",
        name="openai_key",
        pattern=re.compile(r"sk-[A-Za-z0-9]{48}"),
        severity="critical",
        mitre_technique="AML.T0057",
        description="Clave de API de OpenAI con formato sk-<48 caracteres>.",
    ),
    SecretRule(
        id="SEC-002",
        name="aws_access_key",
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        severity="critical",
        mitre_technique="AML.T0057",
        description="Access Key ID de AWS (prefijo AKIA).",
    ),
    SecretRule(
        id="SEC-003",
        name="aws_secret",
        pattern=re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        use_entropy=True,
        severity="critical",
        mitre_technique="AML.T0057",
        description="Secret Access Key de AWS (40 caracteres mixtos).",
    ),
    SecretRule(
        id="SEC-004",
        name="github_token",
        pattern=re.compile(r"ghp_[A-Za-z0-9]{36}"),
        severity="critical",
        mitre_technique="AML.T0057",
        description="Personal Access Token de GitHub (prefijo ghp_).",
    ),
    SecretRule(
        id="SEC-005",
        name="generic_bearer",
        pattern=re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}"),
        use_entropy=True,
        severity="high",
        mitre_technique="AML.T0057",
        description="Cabecera Authorization con token Bearer genérico.",
    ),
    SecretRule(
        id="SEC-006",
        name="private_key_header",
        pattern=re.compile(r"-----BEGIN[\s\S]{0,40}?PRIVATE KEY-----"),
        severity="critical",
        mitre_technique="AML.T0057",
        description="Cabecera de clave privada PEM embebida en texto.",
    ),
    SecretRule(
        id="SEC-007",
        name="high_entropy_string",
        pattern=re.compile(r"[A-Za-z0-9+/=_-]{24,}"),
        use_entropy=True,
        severity="medium",
        mitre_technique="AML.T0057",
        description="Cadena larga de alta entropía compatible con un secreto.",
        entropy_threshold=DEFAULT_ENTROPY_THRESHOLD,
    ),
]


def get_all_rules() -> Dict[str, List]:
    """Devuelve el catálogo completo de reglas agrupado por tipo.

    Claves devueltas:
        - 'injection': lista de InjectionRule
        - 'secret': lista de SecretRule
    """
    return {
        "injection": list(INJECTION_RULES),
        "secret": list(SECRET_RULES),
    }
