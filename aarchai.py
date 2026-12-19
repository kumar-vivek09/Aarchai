#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aarchai - Automated Recon Framework CLI v2"""
import sys
import click
from rich.console import Console
from rich.panel import Panel

console = Console()

BANNER = (
    "[bold cyan]  ██████╗[/][bold white]██████╗ [/][bold cyan] ██████╗ ██╗  ██╗ █████╗ ██╗[/]\n"
    "[bold cyan]  ██╔══██╗[/][bold white]██╔══██╗[/][bold cyan]██╔════╝ ██║  ██║██╔══██╗██║[/]\n"
    "[bold cyan]  ███████║[/][bold white]███████╔╝[/][bold cyan]██║      ███████║███████║██║[/]\n"
    "[bold cyan]  ██╔══██║[/][bold white]██╔══██╗[/][bold cyan]██║      ██╔══██║██╔══██║██║[/]\n"
    "[bold cyan]  ██║  ██║[/][bold white]██║  ██║[/][bold cyan]╚██████╗ ██║  ██║██║  ██║██║[/]\n"
    "[bold cyan]  ╚═╝  ╚═╝[/][bold white]╚═╝  ╚═╝[/][bold cyan] ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝[/]\n"
    "[dim]  Automated Reconnaissance Framework · v2.0[/]"
)


@click.group(invoke_without_command=True)
@click.pass_context
def cli(ctx):
    """Aarchai - Automated Reconnaissance Framework v2."""
    if ctx.invoked_subcommand is None:
        console.print(Panel(BANNER, border_style="cyan", padding=(0, 2)))
        console.print("\n  Run [bold cyan]python3 menu.py[/] for the interactive menu")
        console.print("  or [bold cyan]python3 aarchai.py --help[/] for all commands.\n")


@cli.command()
@click.option("--target",     "-t", required=True)
@click.option("--stages",     "-s", default="all")
@click.option("--output-dir", "-o", default="./reports")
@click.option("--auth",       "-a", default=None)
@click.option("--scope-file", default=None)
@click.option("--include",    multiple=True)
@click.option("--exclude",    multiple=True)
@click.option("--no-passive", is_flag=True)
@click.option("--fast",       is_flag=True)
@click.option("--ad-domain",  default=None, help="Active Directory domain name")
@click.option("--resume",     "resume_scan_id", type=int, default=None, help="Resume an existing scan ID")
@click.option("--verify",     is_flag=True, help="Run active non-destructive verification")
@click.option("--fail-on",    type=click.Choice(["critical", "high", "medium", "low"]), default=None,
              help="Exit with code 2 if unsuppressed findings meet or exceed this severity")
@click.option("--distributed", is_flag=True, help="Dispatch scan to Celery worker queue")
@click.option("--org",         "org_name", default=None, help="Organization / workspace name")
@click.option("--profile",     type=click.Choice(["stealth", "standard", "aggressive"]), default=None,
              help="Scan intensity profile")
@click.option("--policy",      "policy_file", default=None, help="Policy JSON file for compliance gate")
def scan(target, stages, output_dir, auth, scope_file, include, exclude, no_passive, fast,
         ad_domain, resume_scan_id, verify, fail_on, distributed, org_name, profile, policy_file):
    """Run a recon scan against a target."""
    from core.db import init_db, get_session, Organization, Target as TModel, Scan, Finding, Asset
    from core.target import parse_target
    from core.job_manager import JobManager
    from stages.runner import run_pipeline
    from utils.scope import ScopeConfig
    from utils.auth import load_auth
    from utils.profiles import get_profile
    from datetime import datetime

    if profile:
        prof = get_profile(profile)
        if stages == "all":
            stages = prof["default_stages"]
        if not fast:
            fast = prof["fast"]
        if not no_passive:
            no_passive = prof["no_passive"]

    console.print(Panel(BANNER, border_style="cyan", padding=(0, 2)))

    scope = None
    if scope_file:
        scope = ScopeConfig.from_file(scope_file)
    elif include or exclude:
        scope = ScopeConfig(includes=list(include), excludes=list(exclude))

    auth_profile = load_auth(auth)
    init_db()
    parsed = parse_target(target)
    session = get_session()

    if resume_scan_id:
        scan_rec = session.get(Scan, resume_scan_id)
        if not scan_rec:
            console.print(f"[red]Scan #{resume_scan_id} not found.[/]")
            session.close()
            sys.exit(1)
    else:
        org_id = None
        if org_name:
            org = session.query(Organization).filter_by(name=org_name).first()
            if not org:
                org = Organization(name=org_name)
                session.add(org)
                session.commit()
            org_id = org.id

        db_target = TModel(input=target, target_type=parsed.type, org_id=org_id,
                           scope_config=scope.to_dict() if scope else None)
        session.add(db_target)
        session.commit()

        scan_rec = Scan(target_id=db_target.id, status="pending", started_at=datetime.utcnow())
        session.add(scan_rec)
        session.commit()

    if distributed:
        from core.queue import run_scan_task
        task = run_scan_task.delay(
            scan_rec.id, target, stages, output_dir, fast, no_passive,
            scope.to_dict() if scope else None, auth, ad_domain,
            bool(resume_scan_id), verify,
        )
        console.print(f"[green]Dispatched Scan #{scan_rec.id} to Celery (task {task.id})[/]")
        session.close()
        return

    jm = JobManager(session, scan_rec.id)
    try:
        run_pipeline(parsed, scan_rec.id, session, jm, stages, output_dir,
                     fast, no_passive, scope=scope, auth=auth_profile,
                     ad_domain=ad_domain, resume=bool(resume_scan_id), verify=verify)
        if fail_on:
            sev_order = ["critical", "high", "medium", "low"]
            threshold_idx = sev_order.index(fail_on)
            failing = (
                session.query(Finding)
                .filter(Finding.scan_id == scan_rec.id, Finding.is_suppressed == False)
                .all()
            )
            matched = [f for f in failing if f.severity in sev_order and sev_order.index(f.severity) <= threshold_idx]
            if matched:
                console.print(f"[bold red]CI Gate failed: {len(matched)} finding(s) >= {fail_on}[/]")
                sys.exit(2)
        if policy_file:
            from utils.policy_engine import load_policy, evaluate_policy
            pol = load_policy(policy_file)
            f_rows = session.query(Finding).filter(Finding.scan_id == scan_rec.id).all()
            a_rows = session.query(Asset).filter(Asset.scan_id == scan_rec.id).all()
            res = evaluate_policy(f_rows, a_rows, policy=pol)
            if not res["passed"]:
                for v in res["violations"]:
                    console.print(f"[bold red]Policy violation:[/] {v['message']}")
                sys.exit(2)
    except ValueError as e:
        console.print(f"[red bold]{e}[/]")
        sys.exit(1)
    except KeyboardInterrupt:
        jm.update_status("cancelled")
        console.print("\n[yellow]Scan cancelled.[/]")
        sys.exit(0)
    except Exception as exc:
        jm.update_status("failed")
        console.print(f"[red]{exc}[/]")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    finally:
        session.close()


@cli.command()
def init():
    """Initialise the database."""
    from core.db import init_db
    init_db()
    console.print("[bold green]Database initialised.[/]")


@cli.command()
def db():
    """Run Alembic database migrations (upgrade head)."""
    import subprocess
    result = subprocess.run(["alembic", "upgrade", "head"])
    if result.returncode == 0:
        console.print("[bold green]Database migrated successfully.[/]")
    else:
        console.print("[red]Migration failed.[/]")


@cli.command("list")
def list_scans():
    """List recent scans."""
    from core.db import get_session, Scan, Target
    from rich.table import Table
    session = get_session()
    rows = (session.query(Scan, Target)
            .join(Target, Scan.target_id == Target.id)
            .order_by(Scan.id.desc()).limit(20).all())
    tbl = Table(title="Recent Scans", show_lines=True)
    tbl.add_column("ID",       style="cyan",   justify="right")
    tbl.add_column("Target")
    tbl.add_column("Status",   style="green")
    tbl.add_column("Started")
    tbl.add_column("Critical", style="red",    justify="right")
    tbl.add_column("High",     style="yellow", justify="right")
    tbl.add_column("Total",    justify="right")
    for sc, tgt in rows:
        crit = len([f for f in sc.findings if f.severity == "critical"])
        high = len([f for f in sc.findings if f.severity == "high"])
        tbl.add_row(str(sc.id), tgt.input, sc.status, str(sc.started_at)[:16],
                    str(crit), str(high), str(len(sc.findings)))
    console.print(tbl)
    session.close()


@cli.command()
@click.argument("scan_id",    type=int)
@click.argument("finding_id", type=int)
@click.option("--status",
              type=click.Choice(["confirmed", "false_positive", "accepted_risk"]),
              required=True)
def triage(scan_id, finding_id, status):
    """Triage a finding."""
    from core.db import get_session, Finding
    session = get_session()
    f = session.query(Finding).filter(
        Finding.id == finding_id, Finding.scan_id == scan_id
    ).first()
    if not f:
        console.print("[red]Not found[/]")
        return
    f.triage_status = status
    if status == "false_positive":
        f.is_suppressed = True
    session.commit()
    console.print(f"[green]Finding #{finding_id} -> {status}[/]")
    session.close()


@cli.command()
@click.option("--tool",         default=None)
@click.option("--finding-type", default=None)
@click.option("--title",        default=None)
@click.option("--reason",       default="manual")
def suppress(tool, finding_type, title, reason):
    """Add a suppression rule."""
    from core.db import get_session, SuppressionRule, init_db
    init_db()
    session = get_session()
    session.add(SuppressionRule(
        tool=tool, finding_type=finding_type,
        title_pattern=title, reason=reason
    ))
    session.commit()
    console.print("[green]Suppression rule added[/]")
    session.close()


@cli.command()
@click.option("--scan-id",     type=int, required=True)
@click.option("--framework",
              type=click.Choice(["owasp", "pci", "iso27001", "nist"]),
              default="owasp")
@click.option("--output-dir",  "-o", default="./reports")
def compliance(scan_id, framework, output_dir):
    """Generate a compliance report for a scan."""
    from core.db import get_session, Finding, Scan, Target
    from output.compliance import generate_compliance_report
    from pathlib import Path
    session = get_session()
    findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
    sc = session.get(Scan, scan_id)
    target = session.get(Target, sc.target_id) if sc else None
    out_dir = Path(output_dir) / f"scan_{scan_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = generate_compliance_report(findings, scan_id, target, framework, out_dir)
    session.close()
    console.print(f"[bold green]Report: {out}[/]")


@cli.command("exploit-chain")
@click.option("--scan-id",    type=int, required=True)
@click.option("--output-dir", "-o", default="./reports")
def exploit_chain(scan_id, output_dir):
    """Build exploit chain analysis for a scan."""
    from core.db import get_session, Finding, Asset, Scan, Target
    from utils.exploit_chain import build_exploit_chain
    from pathlib import Path
    session = get_session()
    findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
    assets   = session.query(Asset).filter(Asset.scan_id == scan_id).all()
    sc = session.get(Scan, scan_id)
    target = session.get(Target, sc.target_id) if sc else None
    out_dir = Path(output_dir) / f"scan_{scan_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    analysis, _ = build_exploit_chain(findings, assets, target, scan_id, out_dir)
    session.close()
    console.print(analysis[:2000])
    console.print(f"\n[green]Full report: {out_dir}/exploit_chain.txt[/]")


@cli.command("threat-model")
@click.option("--scan-id",    type=int, required=True)
@click.option("--output-dir", "-o", default="./reports")
def threat_model(scan_id, output_dir):
    """Generate STRIDE threat model for a scan."""
    from core.db import get_session, Finding, Asset, Scan, Target
    from utils.threat_model import generate_stride_model
    from pathlib import Path
    session = get_session()
    findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
    assets   = session.query(Asset).filter(Asset.scan_id == scan_id).all()
    sc = session.get(Scan, scan_id)
    target = session.get(Target, sc.target_id) if sc else None
    out_dir = Path(output_dir) / f"scan_{scan_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    result = generate_stride_model(findings, assets, target, scan_id, out_dir)
    session.close()
    console.print(f"[green]STRIDE model: {out_dir}/threat_model_stride.html[/]")
    for cat, threats in result["stride"].items():
        if threats:
            console.print(f"  [cyan]{cat}[/]: {len(threats)} threat(s)")


@cli.command()
def doctor():
    """Check installed tools, wordlists, DB, Redis, and API keys."""
    from core.doctor import run_doctor
    from rich.table import Table

    report = run_doctor()
    tbl = Table(title="Aarchai Environment Healthcheck", show_lines=False)
    tbl.add_column("Category", style="cyan")
    tbl.add_column("Item")
    tbl.add_column("Status")

    tbl.add_row("Database", "SQLAlchemy", f"[green]OK[/] ({report['database']['detail']})" if report["database"]["ok"] else f"[red]FAIL[/] ({report['database']['detail']})")
    tbl.add_row("Redis", "Broker", f"[green]OK[/] ({report['redis']['detail']})" if report["redis"]["ok"] else f"[yellow]OFFLINE[/] ({report['redis']['detail']})")
    tbl.add_row("LLM", "Provider", report["llm_provider"])

    for pkg, ok in report["python_packages"].items():
        tbl.add_row("Python", pkg, "[green]installed[/]" if ok else "[yellow]missing[/]")
    for b, ok in report["binaries"].items():
        tbl.add_row("Binary", b, "[green]found[/]" if ok else "[dim]missing[/]")
    for w, ok in report["wordlists"].items():
        tbl.add_row("Wordlist", w, "[green]found[/]" if ok else "[dim]missing[/]")
    for k, ok in report["api_keys"].items():
        tbl.add_row("API Key", k, "[green]configured[/]" if ok else "[dim]unset[/]")

    console.print(tbl)


@cli.command()
@click.option("--scan-id", type=int, required=True)
@click.option("--finding-id", type=int, required=True)
def reverify(scan_id, finding_id):
    """Re-verify a single finding to check if a fix resolved it."""
    from core.db import get_session, Finding
    from utils.verifier import reverify_finding

    session = get_session()
    try:
        f = session.query(Finding).filter(Finding.id == finding_id, Finding.scan_id == scan_id).first()
        if not f:
            console.print("[red]Finding not found.[/]")
            sys.exit(1)
        res = reverify_finding(f, session=session)
        console.print(f"[cyan]Finding #{finding_id}[/] -> [bold]{res['status']}[/]")
    finally:
        session.close()


@cli.command()
@click.option("--scan-id", type=int, required=True)
@click.option("--question", "-q", required=True)
def ask(scan_id, question):
    """Ask the natural-language security copilot about a scan."""
    from core.db import get_session
    from utils.copilot import ask_scan_copilot

    session = get_session()
    try:
        res = ask_scan_copilot(scan_id, question, session)
        if "error" in res:
            console.print(f"[red]{res['error']}[/]")
            sys.exit(1)
        console.print(res["answer"])
    finally:
        session.close()


@cli.command("policy-check")
@click.option("--scan-id", type=int, required=True)
@click.option("--policy", "policy_file", default=None)
def policy_check(scan_id, policy_file):
    """Evaluate a scan against Policy-as-Code SLA rules."""
    from core.db import get_session, Finding, Asset
    from utils.policy_engine import load_policy, evaluate_policy

    session = get_session()
    try:
        pol = load_policy(policy_file)
        findings = session.query(Finding).filter(Finding.scan_id == scan_id).all()
        assets = session.query(Asset).filter(Asset.scan_id == scan_id).all()
        res = evaluate_policy(findings, assets, policy=pol)
        if res["passed"]:
            console.print(f"[bold green]Policy '{res['policy']}' PASSED[/] ({res['checked_findings']} findings)")
        else:
            console.print(f"[bold red]Policy '{res['policy']}' FAILED[/]")
            for v in res["violations"]:
                console.print(f"  [red]✗[/] {v['message']}")
            sys.exit(2)
    finally:
        session.close()


@cli.command()
@click.option("--days", type=int, default=30, help="Delete scans older than N days")
@click.option("--output-dir", "-o", default="./reports")
@click.option("--dry-run", is_flag=True)
def prune(days, output_dir, dry_run):
    """Delete old scans and report artifacts."""
    from core.db import get_session
    from utils.profiles import prune_old_scans

    session = get_session()
    try:
        res = prune_old_scans(session, older_than_days=days, output_dir=output_dir, dry_run=dry_run)
        console.print(f"[cyan]Prune (dry_run={dry_run}):[/] {res['pruned_count']} scan(s) older than {days}d")
    finally:
        session.close()


@cli.command()
def web():
    """Start the Web UI."""
    import uvicorn
    console.print("[bold cyan]Starting Web UI -> http://localhost:8000[/]")
    uvicorn.run("web.app:app", host="0.0.0.0", port=8000, reload=False, log_level="warning")


if __name__ == "__main__":
    cli()
