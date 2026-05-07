"""
CLI entry point — provides a command-line interface for the SDLC Assistant.

Commands:
    scan      Run security scanners on a target path.
    analyze   Scan + AI analysis on findings.
    report    Scan + analyze + generate markdown report.

Usage:
    sdlc-assist scan ./my-project
    sdlc-assist analyze ./my-project --provider openai
    sdlc-assist report ./my-project --output ./reports
"""

from __future__ import annotations

import sys

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from sdlc_assistant import __version__
from sdlc_assistant.config import setup_logging

console = Console()


# ---------------------------------------------------------------------------
# Main CLI group
# ---------------------------------------------------------------------------
@click.group()
@click.version_option(version=__version__, prog_name="sdlc-assist")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging.")
def main(verbose: bool) -> None:
    """🛡️  SDLC Assistant — AI-powered security scanning and analysis."""
    setup_logging("DEBUG" if verbose else "INFO")


# ---------------------------------------------------------------------------
# scan — run scanners only
# ---------------------------------------------------------------------------
@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--scanner", "-s",
    multiple=True,
    default=["semgrep", "bandit"],
    help="Scanners to run (can be specified multiple times).",
)
def scan(target: str, scanner: tuple[str, ...]) -> None:
    """Run security scanners on TARGET and display results."""
    from sdlc_assistant.scanner.parser import merge_findings, run_all_scanners

    console.print(Panel(
        f"[bold cyan]Scanning:[/bold cyan] {target}",
        title="🛡️  SDLC Assistant",
        border_style="cyan",
    ))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Running scanners...", total=None)
        results = run_all_scanners(target, list(scanner))
        progress.update(task, description="Scanners complete!")

    # Check for errors
    all_errors = [e for r in results for e in r.errors]
    if all_errors:
        console.print("\n[bold yellow]⚠️  Scanner Warnings:[/bold yellow]")
        for err in all_errors:
            console.print(f"  • {err}")

    # Display findings
    findings = merge_findings(results)
    _display_findings_table(findings)


# ---------------------------------------------------------------------------
# analyze — scan + AI analysis
# ---------------------------------------------------------------------------
@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--scanner", "-s",
    multiple=True,
    default=["semgrep", "bandit"],
    help="Scanners to run.",
)
@click.option(
    "--provider", "-p",
    default=None,
    type=click.Choice(["openai", "groq", "gemini"]),
    help="AI provider (overrides AI_PROVIDER env var).",
)
@click.option(
    "--max-findings", "-m",
    default=25,
    help="Maximum findings to analyze with AI.",
)
def analyze(target: str, scanner: tuple[str, ...], provider: str | None, max_findings: int) -> None:
    """Scan TARGET and enrich findings with AI analysis."""
    from sdlc_assistant.ai.analyzer import analyze_findings
    from sdlc_assistant.ai.client import AIClient
    from sdlc_assistant.scanner.parser import merge_findings, run_all_scanners

    console.print(Panel(
        f"[bold cyan]Scanning & Analyzing:[/bold cyan] {target}",
        title="🛡️  SDLC Assistant",
        border_style="cyan",
    ))

    # Step 1: Scan
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Running scanners...", total=None)
        results = run_all_scanners(target, list(scanner))
        progress.update(task, description="Scanners complete!")

    findings = merge_findings(results)

    if not findings:
        console.print("[bold green]✅ No findings — clean scan![/bold green]")
        return

    # Step 2: AI Analysis
    console.print(f"\n[bold]Analyzing {min(len(findings), max_findings)} findings with AI...[/bold]")
    try:
        client = AIClient(provider=provider)
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("AI analysis in progress...", total=None)
            findings = analyze_findings(client, findings, max_findings=max_findings)
            progress.update(task, description="AI analysis complete!")
    except Exception as exc:
        console.print(f"[bold red]AI analysis failed:[/bold red] {exc}")
        console.print("[dim]Displaying raw scanner results instead.[/dim]")

    _display_findings_table(findings, show_ai=True)


# ---------------------------------------------------------------------------
# report — scan + analyze + generate markdown
# ---------------------------------------------------------------------------
@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--scanner", "-s",
    multiple=True,
    default=["semgrep", "bandit"],
    help="Scanners to run.",
)
@click.option(
    "--provider", "-p",
    default=None,
    type=click.Choice(["openai", "groq", "gemini"]),
    help="AI provider.",
)
@click.option(
    "--output", "-o",
    default="reports_output",
    help="Output directory for the report.",
)
@click.option(
    "--max-findings", "-m",
    default=25,
    help="Maximum findings to analyze with AI.",
)
@click.option(
    "--no-ai",
    is_flag=True,
    help="Skip AI analysis (scanner-only report).",
)
def report(
    target: str,
    scanner: tuple[str, ...],
    provider: str | None,
    output: str,
    max_findings: int,
    no_ai: bool,
) -> None:
    """Scan TARGET, analyze with AI, and generate a markdown report."""
    from sdlc_assistant.reports.generator import generate_report, save_report
    from sdlc_assistant.scanner.parser import merge_findings, run_all_scanners

    console.print(Panel(
        f"[bold cyan]Full Security Report:[/bold cyan] {target}",
        title="🛡️  SDLC Assistant",
        border_style="cyan",
    ))

    # Step 1: Scan
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Running scanners...", total=None)
        results = run_all_scanners(target, list(scanner))
        progress.update(task, description="Scanners complete!")

    findings = merge_findings(results)
    scanners_used = list({r.scanner for r in results})

    if not findings:
        console.print("[bold green]✅ No findings — clean scan![/bold green]")

    # Step 2: AI Analysis (optional)
    if findings and not no_ai:
        console.print(f"\n[bold]Analyzing {min(len(findings), max_findings)} findings with AI...[/bold]")
        try:
            from sdlc_assistant.ai.analyzer import analyze_findings
            from sdlc_assistant.ai.client import AIClient

            client = AIClient(provider=provider)
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                task = progress.add_task("AI analysis in progress...", total=None)
                findings = analyze_findings(client, findings, max_findings=max_findings)
                progress.update(task, description="AI analysis complete!")
        except Exception as exc:
            console.print(f"[bold yellow]⚠️  AI analysis skipped:[/bold yellow] {exc}")

    # Step 3: Generate Report
    report_content = generate_report(findings, target, scanners_used)
    filepath = save_report(report_content, output)

    console.print(f"\n[bold green]📄 Report saved:[/bold green] {filepath}")
    _display_findings_table(findings, show_ai=not no_ai)


# ---------------------------------------------------------------------------
# Helper: Rich table for findings
# ---------------------------------------------------------------------------
def _display_findings_table(findings: list, show_ai: bool = False) -> None:
    """Display a summary table of findings using Rich."""
    if not findings:
        console.print("\n[bold green]✅ No security findings detected![/bold green]")
        return

    table = Table(
        title=f"\n🔍 {len(findings)} Security Findings",
        show_header=True,
        header_style="bold white",
        border_style="dim",
    )
    table.add_column("#", style="dim", width=4)
    table.add_column("Severity", width=10)
    table.add_column("Scanner", width=10)
    table.add_column("Rule", width=30)
    table.add_column("Location", width=35)

    if show_ai:
        table.add_column("AI Severity", width=12)
        table.add_column("False +?", width=9)

    severity_colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "dim",
        "UNKNOWN": "dim",
    }

    for i, f in enumerate(findings, 1):
        severity_style = severity_colors.get(f.severity.value, "dim")
        row = [
            str(i),
            f"[{severity_style}]{f.severity.value}[/{severity_style}]",
            f.scanner,
            f.rule_id[:28],
            f.location[:33],
        ]

        if show_ai and f.ai_analysis:
            ai_sev = f.ai_analysis.get("adjusted_severity", "—")
            ai_style = severity_colors.get(ai_sev, "dim")
            is_fp = "⚠️ Yes" if f.ai_analysis.get("is_false_positive") else "No"
            row.extend([
                f"[{ai_style}]{ai_sev}[/{ai_style}]",
                is_fp,
            ])
        elif show_ai:
            row.extend(["—", "—"])

        table.add_row(*row)

    console.print(table)

    # Summary stats
    from sdlc_assistant.scanner.models import Severity
    counts = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    summary_parts = []
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if counts.get(sev, 0) > 0:
            color = severity_colors.get(sev, "dim")
            summary_parts.append(f"[{color}]{sev}: {counts[sev]}[/{color}]")

    if summary_parts:
        console.print(f"\n📊 Summary: {' │ '.join(summary_parts)}")


if __name__ == "__main__":
    main()
