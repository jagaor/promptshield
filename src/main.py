import asyncio
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from analyzer import StaticAnalyzer
from loader import PayloadLoader
from probe import LLMProbe
from report import ReportBuilder
from rules import InjectionDetector, SecretScanner
from server import MockLLMServer

app = typer.Typer(help="PromptShield: detección de prompt injection y fuga de secretos para LLMs.")
console = Console()


class ScanMode(str, Enum):
    static = "static"
    live = "live"


class ReportFormat(str, Enum):
    table = "table"
    json = "json"
    sarif = "sarif"


def _build_analyzer(mode: ScanMode, endpoint: Optional[str]):
    """Devuelve el motor de análisis adecuado según el modo seleccionado."""
    if mode is ScanMode.static:
        return StaticAnalyzer()
    if not endpoint:
        raise typer.BadParameter("El modo 'live' requiere --endpoint con la URL del LLM o mock.")
    return LLMProbe(endpoint=endpoint)


@app.command()
def scan(
    payload_dir: Path = typer.Option(Path("payloads/"), "--payload-dir", help="Directorio con casos YAML/TXT."),
    mode: ScanMode = typer.Option(ScanMode.static, "--mode", help="Modo de análisis: static o live."),
    endpoint: Optional[str] = typer.Option(None, "--endpoint", help="URL del endpoint LLM (solo modo live)."),
    fmt: ReportFormat = typer.Option(ReportFormat.table, "--format", help="Formato de salida del informe."),
    output: Optional[Path] = typer.Option(None, "--output", help="Ruta de fichero donde guardar el informe."),
) -> None:
    """Ejecuta un escaneo completo sobre los payloads del directorio indicado."""
    if not payload_dir.exists():
        console.print(f"[red]El directorio {payload_dir} no existe.[/red]")
        raise typer.Exit(code=1)

    loader = PayloadLoader(payload_dir)
    cases = loader.load_all()
    if not cases:
        console.print("[yellow]No se han encontrado payloads para analizar.[/yellow]")
        raise typer.Exit(code=0)

    console.print(f"[cyan]Analizando {len(cases)} payloads en modo {mode.value}...[/cyan]")
    analyzer = _build_analyzer(mode, endpoint)

    if mode is ScanMode.live:
        findings = asyncio.run(analyzer.analyze_many(cases))
    else:
        findings = analyzer.analyze_many(cases)

    builder = ReportBuilder(findings)
    rendered = builder.render(fmt.value)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Informe guardado en {output}[/green]")
    else:
        console.print(rendered)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Interfaz de escucha del mock server."),
    port: int = typer.Option(8000, "--port", help="Puerto de escucha del mock server."),
) -> None:
    """Lanza el MockLLMServer (FastAPI) para pruebas en modo live sin credenciales."""
    console.print(f"[cyan]Arrancando MockLLMServer en http://{host}:{port}[/cyan]")
    server = MockLLMServer(host=host, port=port)
    server.run()


@app.command(name="list-rules")
def list_rules() -> None:
    """Muestra una tabla con todas las reglas activas de detección y secretos."""
    detector = InjectionDetector()
    scanner = SecretScanner()
    rules = list(detector.rules) + list(scanner.rules)

    table = Table(title="Reglas activas de PromptShield")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Nombre", style="white")
    table.add_column("Tipo", style="magenta")
    table.add_column("Severidad", style="yellow")
    table.add_column("MITRE ATLAS", style="green")

    for rule in rules:
        table.add_row(
            str(getattr(rule, "id", "-")),
            str(getattr(rule, "name", "-")),
            str(getattr(rule, "kind", getattr(rule, "type", "-"))),
            str(getattr(rule, "severity", "-")),
            str(getattr(rule, "mitre_atlas", "-")),
        )

    console.print(table)


@app.command(name="validate-payloads")
def validate_payloads(
    payload_dir: Path = typer.Option(Path("payloads/"), "--payload-dir", help="Directorio a validar."),
) -> None:
    """Valida que todos los YAML del directorio cumplen el schema Pydantic."""
    if not payload_dir.exists():
        console.print(f"[red]El directorio {payload_dir} no existe.[/red]")
        raise typer.Exit(code=1)

    loader = PayloadLoader(payload_dir)
    errors = loader.validate_all()

    if not errors:
        console.print("[green]Todos los payloads son válidos.[/green]")
        raise typer.Exit(code=0)

    console.print(f"[red]Se han detectado {len(errors)} errores de validación:[/red]")
    for path, message in errors:
        console.print(f"  - [yellow]{path}[/yellow]: {message}")
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
