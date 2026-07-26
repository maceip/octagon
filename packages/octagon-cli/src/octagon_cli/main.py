"""Octagon CLI entrypoint (Phase 0 scaffold)."""

from __future__ import annotations

import typer

app = typer.Typer(name="octagon", help="Octagon defensive gym CLI", no_args_is_help=True)


@app.callback()
def _root() -> None:
    """Octagon — cybersecurity defensive gym."""


@app.command("version")
def version() -> None:
    """Print package version."""
    typer.echo("0.1.0")


if __name__ == "__main__":
    app()
