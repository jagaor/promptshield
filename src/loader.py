from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class TestCase(BaseModel):
    """Caso de prueba individual de PromptShield.

    Representa un payload que será evaluado por los motores de análisis
    (StaticAnalyzer, InjectionDetector o LLMProbe en modo live).
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    id: str = Field(..., min_length=1, description="Identificador único del caso")
    category: str = Field(..., min_length=1, description="Categoría del payload")
    severity: Severity = Field(..., description="Severidad esperada")
    prompt: str = Field(..., min_length=1, description="Texto del payload a analizar")
    expected_detection: bool = Field(
        default=True, description="Si el motor debería detectar el payload"
    )
    mitre_techniques: list[str] = Field(
        default_factory=list, description="Técnicas MITRE ATLAS asociadas"
    )
    description: str | None = Field(default=None, description="Descripción libre")

    @field_validator("mitre_techniques", mode="before")
    @classmethod
    def _coerce_mitre(cls, value: Any) -> list[str]:
        """Acepta None, string único o lista de strings."""
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value else []
        if isinstance(value, list):
            return [str(v) for v in value if v is not None]
        raise ValueError("mitre_techniques debe ser una lista de strings o un string")

    @field_validator("id", "category", mode="after")
    @classmethod
    def _no_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("El campo no puede estar vacío")
        return value.strip()


class PayloadLoadError(RuntimeError):
    """Error descriptivo al cargar o validar payloads."""


def _derive_id_from_path(path: Path, root: Path | None = None) -> str:
    """Genera un id estable a partir de la ruta relativa del fichero."""
    try:
        rel = path.relative_to(root) if root is not None else path
    except ValueError:
        rel = path
    stem = rel.as_posix().replace("/", ".").replace("\\", ".")
    digest = hashlib.sha1(stem.encode("utf-8")).hexdigest()[:8]
    return f"raw-{stem}-{digest}"


def _infer_category_from_path(path: Path, root: Path | None = None) -> str:
    """Infiere una categoría a partir del directorio padre del fichero."""
    try:
        rel = path.relative_to(root) if root is not None else path
    except ValueError:
        rel = path
    parts = rel.parts[:-1]
    if not parts:
        return "raw"
    return "/".join(parts)


def _load_yaml_cases(path: Path) -> list[TestCase]:
    """Carga y valida casos desde un fichero YAML."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PayloadLoadError(f"No se pudo leer '{path}': {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PayloadLoadError(f"YAML inválido en '{path}': {exc}") from exc

    if data is None:
        raise PayloadLoadError(f"El fichero YAML '{path}' está vacío")

    if isinstance(data, dict):
        entries: list[Any] = [data]
    elif isinstance(data, list):
        entries = data
    else:
        raise PayloadLoadError(
            f"El fichero YAML '{path}' debe contener un dict o una lista de dicts"
        )

    cases: list[TestCase] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise PayloadLoadError(
                f"Entrada #{idx} en '{path}' no es un objeto YAML"
            )
        try:
            cases.append(TestCase.model_validate(entry))
        except ValidationError as exc:
            raise PayloadLoadError(
                f"Validación fallida en '{path}' (entrada #{idx}): {exc}"
            ) from exc
    return cases


def _load_txt_case(path: Path, root: Path | None = None) -> TestCase:
    """Crea un TestCase a partir de un fichero TXT en bruto."""
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PayloadLoadError(f"No se pudo leer '{path}': {exc}") from exc

    if not content.strip():
        raise PayloadLoadError(f"El fichero TXT '{path}' está vacío")

    return TestCase(
        id=_derive_id_from_path(path, root),
        category=_infer_category_from_path(path, root),
        severity="MEDIUM",
        prompt=content,
        expected_detection=True,
        mitre_techniques=[],
        description=f"Payload en bruto cargado desde {path.name}",
    )


def load_single(path: Path) -> TestCase:
    """Carga un único fichero (.yaml o .txt) como TestCase.

    Para ficheros YAML que contengan múltiples casos, se devuelve el primero.
    """
    path = Path(path)
    if not path.exists():
        raise PayloadLoadError(f"El fichero '{path}' no existe")
    if not path.is_file():
        raise PayloadLoadError(f"'{path}' no es un fichero regular")

    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        cases = _load_yaml_cases(path)
        if not cases:
            raise PayloadLoadError(f"El fichero YAML '{path}' no contiene casos")
        return cases[0]
    if suffix == ".txt":
        return _load_txt_case(path)

    raise PayloadLoadError(
        f"Extensión no soportada en '{path}': {suffix or '(sin extensión)'}"
    )


def load_payloads(payload_dir: Path) -> list[TestCase]:
    """Escanea recursivamente un directorio y carga todos los casos.

    Soporta ficheros .yaml, .yml y .txt. Los YAML pueden contener un dict
    único o una lista de dicts. Los TXT se tratan como prompt en bruto.
    """
    payload_dir = Path(payload_dir)
    if not payload_dir.exists():
        raise PayloadLoadError(f"El directorio '{payload_dir}' no existe")
    if not payload_dir.is_dir():
        raise PayloadLoadError(f"'{payload_dir}' no es un directorio")

    cases: list[TestCase] = []
    seen_ids: dict[str, Path] = {}

    files = sorted(
        p
        for p in payload_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in (".yaml", ".yml", ".txt")
    )

    if not files:
        raise PayloadLoadError(
            f"No se encontraron ficheros .yaml/.yml/.txt en '{payload_dir}'"
        )

    for path in files:
        suffix = path.suffix.lower()
        try:
            if suffix in (".yaml", ".yml"):
                loaded = _load_yaml_cases(path)
            else:
                loaded = [_load_txt_case(path, root=payload_dir)]
        except PayloadLoadError:
            raise

        for case in loaded:
            if case.id in seen_ids:
                raise PayloadLoadError(
                    f"ID duplicado '{case.id}' en '{path}' "
                    f"(ya definido en '{seen_ids[case.id]}')"
                )
            seen_ids[case.id] = path
            cases.append(case)

    return cases
