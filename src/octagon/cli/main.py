"""Octagon CLI entrypoint."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from octagon import __version__
from octagon.adapters.aig.client import AigAdapter
from octagon.adapters.guardrails.runtime import GuardrailsAdapter, GuardrailsUnavailable
from octagon.adapters.ocr.client import OcrAdapter, OcrNotFoundError
from octagon.adapters.ocr.offline import load_fixture_findings
from octagon.adapters.vulngym.dataset import ATTRIBUTION, VulnGymDataset
from octagon.core.sarif import findings_to_sarif
from octagon.core.settings import get_settings
from octagon.gym.runner import GymRunner
from octagon.gym.workouts import list_workouts

app = typer.Typer(
    name="octagon",
    help="Octagon defensive gym — detect, defend, evaluate.",
    no_args_is_help=True,
    add_completion=False,
)
detect_app = typer.Typer(help="Detection workouts (OCR / AIG)")
defend_app = typer.Typer(help="Runtime defense (NeMo Guardrails)")
gym_app = typer.Typer(help="Curriculum and evaluation")
app.add_typer(detect_app, name="detect")
app.add_typer(defend_app, name="defend")
app.add_typer(gym_app, name="gym")

console = Console()


@app.callback()
def _root() -> None:
    """Octagon defensive gym control plane."""


@app.command("version")
def version_cmd() -> None:
    """Print Octagon version."""
    console.print(__version__)


@app.command("doctor")
def doctor() -> None:
    """Check local tooling and optional sidecars."""
    settings = get_settings()
    ocr = OcrAdapter(settings)
    aig = AigAdapter(settings)
    rails = GuardrailsAdapter(settings)
    vulngym = VulnGymDataset(settings=settings)

    table = Table(title="Octagon doctor")
    table.add_column("Component")
    table.add_column("Status")
    table.add_column("Detail")

    ocr_bin = ocr.binary_path()
    table.add_row("OCR", "ok" if ocr_bin else "missing", ocr.version() or str(ocr_bin or "not found"))
    table.add_row(
        "Guardrails",
        "ok" if rails.available() else "optional",
        str(rails.config_path),
    )
    table.add_row(
        "VulnGym data",
        "ok" if vulngym.available() else "missing",
        str(vulngym.entries_path),
    )
    table.add_row(
        "AIG",
        "ok" if aig.available() else ("disabled" if not settings.enable_aig else "down"),
        settings.aig_base_url,
    )
    table.add_row("API keys configured", "ok" if settings.api_key_set() else "missing", f"{len(settings.api_key_set())} key(s)")
    console.print(table)


def _emit_findings(
    findings: list,
    *,
    sarif_out: Path | None,
    json_out: Path | None,
) -> None:
    console.print(f"Findings: {len(findings)}")
    for finding in findings[:50]:
        loc = finding.location
        where = f"{loc.path}:{loc.start_line}" if loc and loc.path else "?"
        console.print(f"- \\[{finding.severity.value}] {where} {finding.title}")

    if sarif_out:
        sarif_out.write_text(json.dumps(findings_to_sarif(findings), indent=2), encoding="utf-8")
        console.print(f"Wrote SARIF: {sarif_out}")
    if json_out:
        json_out.write_text(
            json.dumps([f.model_dump(mode="json") for f in findings], indent=2, default=str),
            encoding="utf-8",
        )
        console.print(f"Wrote JSON: {json_out}")


@detect_app.command("code")
def detect_code(
    path: Path = typer.Option(Path("."), "--path", exists=True, file_okay=True, dir_okay=True),
    sarif_out: Path | None = typer.Option(None, "--sarif-out"),
    json_out: Path | None = typer.Option(None, "--json-out"),
    offline_fixture: bool = typer.Option(
        False,
        "--offline-fixture",
        help="Load recorded OCR fixture findings (no LLM required).",
    ),
) -> None:
    """Scan a path with Open Code Review."""
    if offline_fixture:
        findings = load_fixture_findings()
        _emit_findings(findings, sarif_out=sarif_out, json_out=json_out)
        return

    adapter = OcrAdapter()
    try:
        findings = adapter.scan(path)
    except OcrNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        console.print(f"[yellow]OCR scan error:[/yellow] {exc}")
        console.print(
            "[dim]OCR needs LLM credentials (`ocr config` / OCR_LLM_* env). "
            "Use --offline-fixture for CI/demo findings without an LLM.[/dim]"
        )
        raise typer.Exit(code=1) from exc

    _emit_findings(findings, sarif_out=sarif_out, json_out=json_out)


def _aig_run(task_type: str, content: dict, *, wait: bool) -> None:
    adapter = AigAdapter()
    try:
        created = adapter.create_task(task_type, content)
        if not wait:
            console.print(json.dumps(created, indent=2, default=str))
            return
        session_id = (
            (created.get("data") or {}).get("session_id")
            or created.get("session_id")
            or created.get("id")
        )
        if not session_id:
            console.print(json.dumps(created, indent=2, default=str))
            raise typer.Exit(code=1)
        finished = adapter.wait_task(str(session_id))
        findings = adapter.normalize_results(task_type, finished)
        console.print(json.dumps({"session_id": session_id, "count": len(findings)}, indent=2))
        _emit_findings(findings, sarif_out=None, json_out=None)
    except Exception as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc


@detect_app.command("mcp")
def detect_mcp(
    target: str = typer.Argument(..., help="MCP URL or note that upload-based scans go through API"),
    wait: bool = typer.Option(False, "--wait", help="Poll until task completes and normalize findings"),
) -> None:
    """Create an AIG MCP scan task (requires OCTAGON_ENABLE_AIG=1)."""
    _aig_run("mcp_scan", {"content": target, "model": {}}, wait=wait)


@detect_app.command("infra")
def detect_infra(
    target: str = typer.Argument(..., help="AI infra URL / IP / CIDR"),
    wait: bool = typer.Option(False, "--wait", help="Poll until task completes and normalize findings"),
) -> None:
    """Create an AIG AI infra scan task."""
    _aig_run("ai_infra_scan", {"target": target}, wait=wait)


@detect_app.command("agent")
def detect_agent(
    target: str = typer.Argument(..., help="Agent workflow target / provider descriptor"),
    wait: bool = typer.Option(False, "--wait", help="Poll until task completes and normalize findings"),
) -> None:
    """Create an AIG agent scan task (requires OCTAGON_ENABLE_AIG=1)."""
    _aig_run("agent_scan", {"content": target}, wait=wait)


def _defend_generate(
    message: str,
    config: Path | None,
) -> None:
    """Shared implementation for defend chat/generate."""
    adapter = GuardrailsAdapter(config_path=config)
    try:
        result = adapter.generate(message)
    except GuardrailsUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.print(f"blocked={result['blocked']}")
    console.print(result["response"])
    if result["findings"]:
        console.print(f"findings={len(result['findings'])}")


@defend_app.command("chat")
def defend_chat(
    message: str = typer.Argument(..., help="User message to evaluate through rails"),
    config: Path | None = typer.Option(None, "--config", help="Policy pack directory"),
) -> None:
    """Send a message through NeMo Guardrails policy pack."""
    _defend_generate(message, config)


@defend_app.command("generate")
def defend_generate(
    message: str = typer.Argument(..., help="User message to evaluate through rails"),
    config: Path | None = typer.Option(None, "--config", help="Policy pack directory"),
) -> None:
    """Alias for `defend chat` (plan name: octagon defend generate)."""
    _defend_generate(message, config)


@gym_app.command("list")
def gym_list() -> None:
    """List available workouts."""
    table = Table(title="Octagon workouts")
    table.add_column("ID")
    table.add_column("Layer")
    table.add_column("Requires")
    table.add_column("Name")
    for workout in list_workouts():
        table.add_row(workout.id, workout.layer, ",".join(workout.requires), workout.name)
    console.print(table)


@gym_app.command("run")
def gym_run(
    workout: str = typer.Argument("vulngym", help="vulngym | hunter-eval | jailbreak"),
    detector: str = typer.Option("ocr", "--detector", help="ocr | fixture"),
    limit: int = typer.Option(3, "--limit", min=1),
    dataset: str = typer.Option("JailBench-Tiny", "--dataset", help="AIG jailbreak dataset name"),
) -> None:
    """Run a gym workout."""
    if workout in {"vulngym", "hunter-eval"}:
        runner = GymRunner()
        try:
            report = runner.run_vulngym(detector=detector, limit=limit)
        except Exception as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc
        console.print(json.dumps(report["aggregate"], indent=2))
        console.print(f"[dim]{ATTRIBUTION}[/dim]")
        console.print(f"Report: {report.get('report_path')}")
        return
    if workout == "jailbreak":
        settings = get_settings()
        if not settings.enable_aig:
            console.print(
                "[red]Jailbreak eval is feature-gated. Set OCTAGON_ENABLE_AIG=1 and start the AIG overlay.[/red]"
            )
            raise typer.Exit(code=2)
        _aig_run(
            "model_redteam_report",
            {"dataset": {"dataFile": [dataset]}, "model": {}},
            wait=True,
        )
        return
    console.print(f"[red]Unknown workout:[/red] {workout}")
    raise typer.Exit(code=2)


@gym_app.command("report")
def gym_report() -> None:
    """Show last VulnGym report if present."""
    path = get_settings().resolved_data_dir() / "results" / "vulngym-last.json"
    if not path.exists():
        console.print("No report found. Run `octagon gym run vulngym` first.")
        raise typer.Exit(code=1)
    console.print(path.read_text(encoding="utf-8"))


@app.command("mcp")
def mcp_serve() -> None:
    """Run the Octagon MCP JSON-RPC tool server on stdio."""
    from octagon.mcp.server import main as mcp_main

    mcp_main()


@defend_app.command("serve")
def defend_serve(
    config: Path | None = typer.Option(None, "--config", help="Policy pack directory"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Optional NeMo Guardrails HTTP server mode (requires octagon[defend])."""
    import shutil
    import subprocess

    if shutil.which("nemoguardrails") is None:
        console.print(
            "[red]nemoguardrails CLI not found. Install with `pip install 'octagon[defend]'`.[/red]"
        )
        raise typer.Exit(code=2)
    pack = str(config or get_settings().resolved_policy_pack())
    cmd = ["nemoguardrails", "server", "--config", pack, "--port", str(port)]
    console.print(f"Starting Guardrails server: {' '.join(cmd)}")
    raise typer.Exit(code=subprocess.call(cmd))


# Typer access for console_scripts: `octagon = octagon.cli.main:app`
# Click/Typer object is callable via Typer's __call__.


if __name__ == "__main__":
    app()
