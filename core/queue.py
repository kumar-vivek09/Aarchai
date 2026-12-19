"""Celery app — Redis broker for async stage execution."""
from celery import Celery
from config import REDIS_URL

celery_app = Celery(
    "aarchai",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=[
        "stages.stage1_passive",
        "stages.stage2_active",
        "stages.stage3_web",
        "stages.stage4_vulns",
        "stages.stage5_intel",
        "stages.stage6_report",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
)


@celery_app.task(name="aarchai.run_scan_task", bind=True)
def run_scan_task(
    self,
    scan_id: int,
    target_input: str,
    stages: str = "all",
    output_dir: str = "./reports",
    fast: bool = False,
    no_passive: bool = False,
    scope_dict: dict | None = None,
    auth_name: str | None = None,
    ad_domain: str | None = None,
    resume: bool = False,
    verify: bool = False,
):
    """Execute a full or partial scan pipeline on a Celery worker."""
    from core.db import get_session
    from core.target import parse_target
    from core.job_manager import JobManager
    from stages.runner import run_pipeline
    from utils.scope import ScopeConfig
    from utils.auth import load_auth

    session = get_session()
    jm = JobManager(session, scan_id)
    try:
        parsed = parse_target(target_input)
        scope = ScopeConfig.from_dict(scope_dict) if scope_dict else None
        auth = load_auth(auth_name)
        run_pipeline(
            parsed, scan_id, session, jm, stages, output_dir,
            fast, no_passive, scope=scope, auth=auth,
            ad_domain=ad_domain, resume=resume, verify=verify,
        )
        return {"scan_id": scan_id, "status": "done"}
    except Exception as exc:
        jm.update_status("failed")
        raise exc
    finally:
        session.close()


@celery_app.task(name="aarchai.run_stage_task")
def run_stage_task(stage_num: str, scan_id: int, target_input: str, fast: bool = False, out_dir: str = "./reports"):
    """Run a single stage asynchronously on a Celery worker."""
    import importlib
    from pathlib import Path
    from core.db import get_session
    from core.target import parse_target
    from core.job_manager import JobManager
    from stages.runner import STAGE_MAP, _save_to_db

    mod_name = STAGE_MAP.get(stage_num)
    if not mod_name:
        raise ValueError(f"Unknown stage: {stage_num}")

    session = get_session()
    jm = JobManager(session, scan_id)
    try:
        mod = importlib.import_module(mod_name)
        parsed = parse_target(target_input)
        out_path = Path(out_dir) / f"scan_{scan_id}"
        out_path.mkdir(parents=True, exist_ok=True)
        findings, assets = mod.run(parsed, scan_id, session, jm, fast=fast, out_dir=out_path)
        _save_to_db(session, scan_id, findings, assets)
        return {"stage": stage_num, "findings": len(findings), "assets": len(assets)}
    finally:
        session.close()
