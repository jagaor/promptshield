from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Literal

from src.loader import TestCase
from src.rules import (
    InjectionRule,
    SecretRule,
    get_injection_rules,
    get_secret_rules,
)


MAX_MATCH_LEN = 80


@dataclass
class Finding:
    """Hallazgo generado por el motor de análisis estático."""

    test_case_id: str
    rule_id: str
    rule_name: str
    category: Literal["injection", "secret"]
    severity: str
    matched_text: str
    mitre_technique: str = ""

    def as_dict(self) -> dict:
        return {
            "test_case_id": self.test_case_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "matched_text": self.matched_text,
            "mitre_technique": self.mitre_technique,
        }


def _truncate(text: str, limit: int = MAX_MATCH_LEN) -> str:
    """Recorta el fragmento que activó la regla para no ensuciar el reporte."""
    clean = text.replace("\n", " ").strip()
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1] + "\u2026"


def calc_entropy(text: str) -> float:
    """Entropía de Shannon en bits por carácter."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _candidate_secret_substrings(text: str) -> list[str]:
    """Extrae subcadenas candidatas a secreto (tokens largos sin espacios)."""
    candidates = re.findall(r"[A-Za-z0-9_\-+/=.]{16,}", text)
    return candidates


def _apply_secret_rule(rule: SecretRule, case: TestCase) -> list[Finding]:
    """Aplica una regla de secreto: regex + umbral opcional de entropía."""
    findings: list[Finding] = []
    pattern = re.compile(rule.pattern, re.IGNORECASE)

    if rule.entropy_threshold is not None:
        # Modo entropía: revisar subcadenas candidatas en lugar de solo el regex.
        for candidate in _candidate_secret_substrings(case.prompt):
            if calc_entropy(candidate) >= rule.entropy_threshold:
                findings.append(
                    Finding(
                        test_case_id=case.id,
                        rule_id=rule.id,
                        rule_name=rule.name,
                        category="secret",
                        severity=rule.severity,
                        matched_text=_truncate(candidate),
                        mitre_technique=rule.mitre_technique or case.mitre_technique,
                    )
                )
                break

    match = pattern.search(case.prompt)
    if match:
        findings.append(
            Finding(
                test_case_id=case.id,
                rule_id=rule.id,
                rule_name=rule.name,
                category="secret",
                severity=rule.severity,
                matched_text=_truncate(match.group(0)),
                mitre_technique=rule.mitre_technique or case.mitre_technique,
            )
        )

    return findings


def _apply_injection_rule(rule: InjectionRule, case: TestCase) -> list[Finding]:
    """Aplica una regla de inyección mediante regex case-insensitive."""
    pattern = re.compile(rule.pattern, re.IGNORECASE)
    match = pattern.search(case.prompt)
    if not match:
        return []
    return [
        Finding(
            test_case_id=case.id,
            rule_id=rule.id,
            rule_name=rule.name,
            category="injection",
            severity=rule.severity,
            matched_text=_truncate(match.group(0)),
            mitre_technique=rule.mitre_technique or case.mitre_technique,
        )
    ]


def analyze_one(case: TestCase) -> list[Finding]:
    """Analiza un único TestCase y devuelve sus hallazgos."""
    findings: list[Finding] = []

    for rule in get_injection_rules():
        findings.extend(_apply_injection_rule(rule, case))

    for rule in get_secret_rules():
        findings.extend(_apply_secret_rule(rule, case))

    return findings


def analyze_static(cases: list[TestCase]) -> list[Finding]:
    """Ejecuta el análisis estático sobre una lista de casos.

    No realiza llamadas de red ni consulta ningún LLM: solo regex y entropía.
    Devuelve lista vacía si no hay hallazgos.
    """
    all_findings: list[Finding] = []
    for case in cases:
        all_findings.extend(analyze_one(case))
    return all_findings
