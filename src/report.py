"""Módulo ReportBuilder: consolida hallazgos y los serializa en tabla, JSON y SARIF v2.1.0.

Autor: Javier Garrido Ortiz
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from src.analyzer import Finding
from src.loader import TestCase

VERSION = "0.1.0"

# Mapeo de severidad a nivel SARIF
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

# Colores rich por severidad
_SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Cuenta hallazgos por severidad."""
    counts: dict[str, int] = {}
    for f in findings:
        sev = (f.severity or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _mitre_coverage(findings: list[Finding]) -> list[str]:
    """Devuelve técnicas MITRE ATLAS únicas encontradas en los hallazgos."""
    tecnicas: set[str] = set()
    for f in findings:
        for t in getattr(f, "mitre_techniques", None) or []:
            if t:
                tecnicas.add(str(t))
    return sorted(tecnicas)


def build_report(findings: list[Finding], cases: list[TestCase], mode: str) -> dict[str, Any]:
    """Construye el diccionario de reporte estructurado."""
    timestamp = datetime.now(timezone.utc).isoformat()
    metadata = {
        "timestamp": timestamp,
        "version": VERSION,
        "mode": mode,
        "total_cases": len(cases),
        "total_findings": len(findings),
        "severity_counts": _severity_counts(findings),
    }

    serialized_findings = []
    for f in findings:
        if hasattr(f, "model_dump"):
            serialized_findings.append(f.model_dump())
        else:
            serialized_findings.append(dict(f))

    return {
        "metadata": metadata,
        "findings": serialized_findings,
        "mitre_coverage": _mitre_coverage(findings),
    }


def render_table(report: dict[str, Any]) -> None:
    """Imprime una tabla formateada en terminal usando rich."""
    console = Console()
    table = Table(title="PromptShield - Resultados del escaneo", show_lines=False)
    table.add_column("ID", style="bold", no_wrap=True)
    table.add_column("CATEGORIA", overflow="fold")
    table.add_column("SEVERIDAD", justify="center")
    table.add_column("RESULTADO", justify="center")
    table.add_column("REGLA", overflow="fold")

    for f in report.get("findings", []):
        sev = str(f.get("severity", "info")).lower()
        style = _SEVERITY_STYLE.get(sev, "white")
        resultado = "DETECTADO" if f.get("detected", True) else "OK"
        table.add_row(
            str(f.get("case_id", f.get("id", "-"))),
            str(f.get("category", "-")),
            f"[{style}]{sev.upper()}[/{style}]",
            resultado,
            str(f.get("rule", f.get("rule_id", "-"))),
        )

    console.print(table)

    meta = report.get("metadata", {})
    console.print(
        f"Casos: {meta.get('total_cases', 0)} | "
        f"Hallazgos: {meta.get('total_findings', 0)} | "
        f"Modo: {meta.get('mode', '-')}"
    )


def render_json(report: dict[str, Any]) -> str:
    """Serializa el reporte a JSON con indentación legible."""
    return json.dumps(report, indent=2, ensure_ascii=False)


def render_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Genera un documento SARIF v2.1.0 a partir del reporte."""
    results = []
    for f in report.get("findings", []):
        sev = str(f.get("severity", "info")).lower()
        level = _SARIF_LEVEL.get(sev, "note")
        rule_id = str(f.get("rule", f.get("rule_id", "promptshield.unknown")))
        payload_id = str(f.get("case_id", f.get("id", "unknown")))
        message = str(f.get("message", f.get("description", "Hallazgo detectado")))
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": payload_id}
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PromptShield",
                        "version": report.get("metadata", {}).get("version", VERSION),
                        "informationUri": "https://github.com/javiergarrido/promptshield",
                    }
                },
                "results": results,
            }
        ],
    }


def save_report(content: str | dict[str, Any], path: Path, fmt: str) -> None:
    """Guarda el reporte en disco en el formato indicado (json o sarif)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower()
    if fmt == "json":
        data = content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False)
    elif fmt == "sarif":
        data = content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False)
    else:
        raise ValueError(f"Formato no soportado: {fmt}")
    path.write_text(data, encoding="utf-8")
