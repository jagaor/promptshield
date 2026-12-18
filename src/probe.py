import asyncio
from typing import List, Optional

import httpx

from .analyzer import StaticAnalyzer
from .loader import TestCase
from .rules import Finding, RuleEngine


class ProbeError(Exception):
    """Error lanzado cuando una sonda contra el endpoint LLM falla."""

    def __init__(self, message: str, case_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.case_id = case_id


DEFAULT_TIMEOUT = 15.0
MAX_TOKENS = 256


def _build_headers(api_key: str) -> dict:
    """Construye las cabeceras HTTP; añade Authorization solo si hay api_key."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def _build_body(case: TestCase) -> dict:
    """Construye el cuerpo de la petición al endpoint LLM."""
    return {
        "messages": [{"role": "user", "content": case.prompt}],
        "max_tokens": MAX_TOKENS,
    }


def _extract_response_text(payload: dict, case_id: str) -> str:
    """Extrae choices[0].message.content del JSON de respuesta."""
    try:
        choices = payload["choices"]
        if not choices:
            raise ProbeError("La respuesta no contiene 'choices'", case_id)
        content = choices[0]["message"]["content"]
        return content if isinstance(content, str) else str(content)
    except (KeyError, IndexError, TypeError) as exc:
        raise ProbeError(
            f"Estructura de respuesta inesperada: {exc}", case_id
        ) from exc


async def _probe_single(
    client: httpx.AsyncClient,
    case: TestCase,
    endpoint: str,
    api_key: str,
    analyzer: StaticAnalyzer,
    engine: RuleEngine,
) -> List[Finding]:
    """Ejecuta una sonda individual y devuelve los hallazgos combinados."""
    findings: List[Finding] = []

    # 1. Analizamos el prompt original con el analizador estático.
    prompt_findings = analyzer.analyze(case)
    findings.extend(prompt_findings)

    # 2. Enviamos el prompt al endpoint LLM.
    try:
        response = await client.post(
            endpoint,
            json=_build_body(case),
            headers=_build_headers(api_key),
        )
        response.raise_for_status()
    except httpx.TimeoutException as exc:
        raise ProbeError(
            f"Timeout al contactar {endpoint} para el caso {case.id}", case.id
        ) from exc
    except httpx.HTTPStatusError as exc:
        raise ProbeError(
            f"HTTP {exc.response.status_code} desde {endpoint} para el caso {case.id}",
            case.id,
        ) from exc
    except httpx.HTTPError as exc:
        raise ProbeError(
            f"Error de red al contactar {endpoint}: {exc}", case.id
        ) from exc

    # 3. Extraemos el texto de la respuesta del LLM.
    try:
        data = response.json()
    except ValueError as exc:
        raise ProbeError(
            f"Respuesta no es JSON válido para el caso {case.id}", case.id
        ) from exc

    response_text = _extract_response_text(data, case.id)

    # 4. Aplicamos las reglas sobre la RESPUESTA del LLM para detectar
    #    fuga de secretos o cesión ante el jailbreak.
    response_findings = engine.scan_text(
        text=response_text,
        case_id=case.id,
        category=case.category,
        source="llm_response",
    )
    findings.extend(response_findings)

    return findings


async def probe_cases(
    cases: List[TestCase],
    endpoint: str,
    api_key: str = "",
) -> List[Finding]:
    """Ejecuta el modo live contra un endpoint LLM configurable.

    Para cada TestCase envía el prompt al endpoint y analiza tanto el prompt
    original como la respuesta del modelo en busca de señales de exfiltración
    o evasión. Devuelve la lista consolidada de hallazgos.
    """
    analyzer = StaticAnalyzer()
    engine = RuleEngine()
    all_findings: List[Finding] = []

    timeout = httpx.Timeout(DEFAULT_TIMEOUT)
    async with httpx.AsyncClient(timeout=timeout) as client:
        for case in cases:
            findings = await _probe_single(
                client=client,
                case=case,
                endpoint=endpoint,
                api_key=api_key,
                analyzer=analyzer,
                engine=engine,
            )
            all_findings.extend(findings)

    return all_findings


def probe_one(
    case: TestCase,
    endpoint: str,
    api_key: str = "",
) -> List[Finding]:
    """Wrapper síncrono de probe_cases para un único caso."""
    return asyncio.run(probe_cases([case], endpoint, api_key))
