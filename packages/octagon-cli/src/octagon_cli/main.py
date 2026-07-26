"""Octagon CLI entrypoint."""

from __future__ import annotations

import asyncio

import typer
from rich.console import Console

app = typer.Typer(name="octagon", help="Octagon defensive gym CLI", no_args_is_help=True)
gym_app = typer.Typer(help="VulnGym curriculum commands", no_args_is_help=True)
app.add_typer(gym_app, name="gym")
console = Console()


@app.callback()
def _root() -> None:
    """Octagon — cybersecurity defensive gym."""


@app.command("version")
def version() -> None:
    """Print package version."""
    typer.echo("0.1.0")


@gym_app.command("list")
def gym_list(
    limit: int = typer.Option(20, "--limit", help="Max entries to list"),
) -> None:
    """List available VulnGym benchmark entries."""
    from octagon_gym.dataset import ATTRIBUTION, VulnGymDataset

    ds = VulnGymDataset()
    if not ds.available():
        console.print(
            f"[red]VulnGym data missing at {ds.entries_path}. Run scripts/fetch-vulngym.sh[/red]"
        )
        raise typer.Exit(1)
    entries = ds.list_entries(limit=limit)
    for entry in entries:
        console.print(
            f"{entry.get('entry_id')}  {entry.get('report_id')}  "
            f"{entry.get('repo_url')}@{str(entry.get('commit', ''))[:12]}"
        )
    console.print(f"\n[dim]{ATTRIBUTION}[/dim]")


@gym_app.command("run")
def gym_run(
    curriculum: str = typer.Argument("vulngym", help="Curriculum name (vulngym)"),
    detector: str = typer.Option("ocr", "--detector", help="Detector: ocr|fixture"),
    limit: int = typer.Option(3, "--limit", help="Number of episodes"),
) -> None:
    """Execute VulnGym evaluation episodes and save a signed leaderboard."""
    from octagon_gym.runner import EpisodeRunner

    runner = EpisodeRunner()

    def _progress(msg: str) -> None:
        console.print(f"[cyan]→[/cyan] {msg}")

    try:
        report = asyncio.run(
            runner.run_curriculum(
                curriculum,
                detector=detector,
                limit=limit,
                progress=_progress,
            )
        )
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    recall = report.get("recall", {})
    console.print(
        f"[green]advisory_recall={recall.get('advisory_level'):.3f} "
        f"entry_recall={recall.get('entry_level'):.3f}[/green]"
    )
    console.print(f"results: {report.get('results_path')}")
    console.print(f"[dim]{report.get('attribution_header')}[/dim]")


def main() -> None:
    """Console script entry."""
    app()


if __name__ == "__main__":
    main()
