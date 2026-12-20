"""The Postgres-free serverless deployment's persistence layer - one JSON
blob per entity in Azure Blob Storage, replacing `culprit/db/repository.py`
for the serverless Durable Functions path only (`culprit/serverless/
activities.py` imports this instead). The Docker/Compose deployment is
untouched - it keeps `db/repository.py` + Postgres/SQLite exactly as
before.

Layout (container `settings.blob_runs_container`, default "culprit-runs"):
  runs/{run_id}/run.json                 - RunRecord equivalent
  runs/{run_id}/clusters/{cluster_id}.json - Cluster + its RCAResult, merged
  runs/{run_id}/machines/{vm_id}.json    - MachineOutcomeRecord equivalent
  runs/{run_id}/installation_report.json
  runs/{run_id}/report.zip               - the auto-email bundle (see notify.py)
  index/runs-by-recency.json             - one small, ETag-guarded JSON
                                            array (bounded to the most
                                            recent 500 runs) that answers
                                            historical_cluster_keys() and
                                            "the previous completed run for
                                            this scope_name" with zero
                                            per-run blob reads - both are
                                            genuinely cross-run queries,
                                            the one hard case blob storage
                                            doesn't do for free.
  preflight_findings.json                - wholesale-replaced every scan,
                                            same as PreflightFindingRecord

Deliberately dropped (console/dashboard-only, per management's 2026-12-20
"no dashboard, no UI anymore" scope cut): latest_completed_run_id,
compliance_trend, top_causes, build_dashboard_summary, verdicts,
remediation/promotion-gate/email-log audit trails. `historical_cluster_keys`
and `load_fleet_report`/`compute_trend` are KEPT - they're not dashboard
features, they're what the auto-emailed report itself needs (recurrence
badges, cycle-over-cycle trend), see `notify.py`.
"""
from __future__ import annotations

from datetime import datetime, timezone

from culprit.serverless import blob_store

_INDEX_PATH = "index/runs-by-recency.json"
_MAX_INDEX_ENTRIES = 500
_MAX_PERSISTED_TIMELINE_EVENTS = 50  # same cap as db/repository.py's own


def _container() -> str:
    from culprit.config import settings

    return settings.blob_runs_container


def _iso(value) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else value


def _recency(record: dict) -> str:
    return record.get("created_at") or record["started_at"]


# ── Runs ──────────────────────────────────────────────────────────────────

def save_run(run, stage=None) -> dict:
    from culprit.db.models import RunStage

    stage = stage or RunStage.STARTED
    container = _container()
    path = f"runs/{run.run_id}/run.json"
    existing, _etag = blob_store.get_json(container, path)
    if existing is None:
        record = {
            "run_id": run.run_id,
            "maintenance_configuration_id": run.maintenance_configuration_id,
            "subscription_id": run.subscription_id,
            "scope_name": run.scope_name,
            "trigger_mode": run.trigger_mode.value,
            "started_at": _iso(run.started_at),
            "ended_at": _iso(run.ended_at),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "total_machines": run.total_machines,
            "failed_machines": 0,
            "stage": stage.value,
            "checkpoint": {},
        }
    else:
        record = existing
        record["stage"] = stage.value
    blob_store.put_json(container, path, record)
    _upsert_run_in_index(record)
    return record


def update_run_stage(run_id: str, stage, **fields) -> None:
    container = _container()
    path = f"runs/{run_id}/run.json"
    record, etag = blob_store.get_json(container, path)
    if record is None:
        return
    record["stage"] = stage.value
    for k, v in fields.items():
        record[k] = _iso(v)
    blob_store.put_json(container, path, record, expected_etag=etag)
    _upsert_run_in_index(record)


def _upsert_run_in_index(run_record: dict) -> None:
    def mutate(current):
        index = current or {"entries": []}
        entries = [e for e in index.get("entries", []) if e["run_id"] != run_record["run_id"]]
        existing = next((e for e in index.get("entries", []) if e["run_id"] == run_record["run_id"]), None)
        entries.append(
            {
                "run_id": run_record["run_id"],
                "scope_name": run_record["scope_name"],
                "stage": run_record["stage"],
                "created_at": run_record.get("created_at"),
                "started_at": run_record["started_at"],
                "cluster_keys": existing["cluster_keys"] if existing else [],
            }
        )
        entries.sort(key=_recency, reverse=True)
        index["entries"] = entries[:_MAX_INDEX_ENTRIES]
        return index

    blob_store.update_json(_container(), _INDEX_PATH, mutate)


def _add_cluster_key_to_index(run_id: str, cluster_key: str) -> None:
    def mutate(current):
        index = current or {"entries": []}
        for e in index.get("entries", []):
            if e["run_id"] == run_id:
                if cluster_key not in e.setdefault("cluster_keys", []):
                    e["cluster_keys"].append(cluster_key)
                break
        return index

    blob_store.update_json(_container(), _INDEX_PATH, mutate)


# ── Clusters + RCA results ───────────────────────────────────────────────

def save_cluster(cluster) -> dict:
    container = _container()
    path = f"runs/{cluster.run_id}/clusters/{cluster.cluster_id}.json"
    existing, _etag = blob_store.get_json(container, path)
    if existing is not None:
        return existing
    record = {
        "cluster_id": cluster.cluster_id,
        "run_id": cluster.run_id,
        "cluster_key": cluster.cluster_key,
        "size": cluster.size,
        "representative_vm_id": cluster.representative_vm_id,
        "fingerprint_json": cluster.fingerprint.model_dump(mode="json"),
        "members_json": [m.model_dump(mode="json") for m in cluster.members],
        "rca_result": None,
    }
    blob_store.put_json(container, path, record)
    _add_cluster_key_to_index(cluster.run_id, cluster.cluster_key)
    return record


def save_rca_result(run_id: str, result, consecutive_cycles: int = 1) -> dict:
    """Diverges from db/repository.py's signature (no implicit run_id
    lookup from cluster_id alone) - blob storage's path convention nests
    a cluster under its run, so the caller (already holding the Cluster,
    not just the RCAResult) passes run_id straight through. See this
    module's own docstring: "mirror where honest, diverge where the
    query shape itself changes.\""""

    def mutate(current):
        record = current or {"cluster_id": result.cluster_id, "run_id": run_id}
        record["rca_result"] = {
            "cause_family": result.cause_family.value,
            "origin": result.origin.value,
            "confidence": result.confidence,
            "result_json": result.model_dump(mode="json"),
            "consecutive_cycles": consecutive_cycles,
        }
        return record

    return blob_store.update_json(_container(), f"runs/{run_id}/clusters/{result.cluster_id}.json", mutate)


# ── Machine outcomes ─────────────────────────────────────────────────────

def save_machine_outcomes(run_id: str, cluster_key: str, bundles) -> None:
    container = _container()
    for bundle in bundles:
        record = {
            "run_id": run_id,
            "vm_id": bundle.machine.vm_id,
            "vm_name": bundle.machine.vm_name,
            "cluster_key": cluster_key,
            "status": bundle.outcome.status,
            "error_code": bundle.outcome.error_code,
            "error_message": bundle.outcome.error_message,
            "error_details_json": [d.model_dump() for d in bundle.outcome.error_details],
            "packages_failed_json": bundle.outcome.packages_failed,
            "kbs_failed_json": bundle.outcome.kbs_failed,
            "reboot_status": bundle.outcome.reboot_status,
            "started_at": _iso(bundle.outcome.started_at),
            "ended_at": _iso(bundle.outcome.ended_at),
            "window_minutes": bundle.outcome.window_minutes,
            "collection_gaps_json": bundle.collection_gaps,
            "patch_extension_status_json": bundle.patch_extension_status,
            "timeline_json": [
                e.model_dump(mode="json") for e in bundle.timeline_sorted()[-_MAX_PERSISTED_TIMELINE_EVENTS:]
            ],
            "checks_performed_json": bundle.checks_performed,
            "checks_unavailable_json": bundle.checks_unavailable,
            "sources_attempted_json": [s.value for s in bundle.sources_attempted],
            "checks_finding_counts_json": bundle.checks_finding_counts,
        }
        blob_store.put_json(container, f"runs/{run_id}/machines/{bundle.machine.vm_id}.json", record)


# ── Recurrence ───────────────────────────────────────────────────────────

def historical_cluster_keys(before_run_id: str, limit: int = 12) -> list[list[str]]:
    index, _etag = blob_store.get_json(_container(), _INDEX_PATH)
    if index is None:
        return []
    entries = index.get("entries", [])
    current = next((e for e in entries if e["run_id"] == before_run_id), None)
    if current is None:
        return []
    current_recency = _recency(current)
    prior = [e for e in entries if _recency(e) < current_recency]
    prior.sort(key=_recency, reverse=True)
    return [list(e.get("cluster_keys", [])) for e in prior[:limit]]


# ── Fleet report (what the auto-emailed report is built from) ───────────

def _patch_run_from_dict(run_record: dict):
    from culprit.models.patch_run import PatchRun

    return PatchRun(
        run_id=run_record["run_id"],
        maintenance_configuration_id=run_record["maintenance_configuration_id"],
        subscription_id=run_record["subscription_id"],
        scope_name=run_record["scope_name"],
        started_at=datetime.fromisoformat(run_record["started_at"]),
        ended_at=datetime.fromisoformat(run_record["ended_at"]) if run_record.get("ended_at") else None,
        total_machines=run_record["total_machines"],
    )


def _load_fleet_report_core(run_id: str):
    from culprit.models.cluster import Cluster, ClusterMember, Fingerprint
    from culprit.models.evidence import PatchOutcome
    from culprit.models.report import ClusterReportEntry, FleetReport, MachineRow
    from culprit.models.taxonomy import CauseFamily
    from culprit.models.rca import RCAResult
    from culprit.pipeline.advisor import compute_recurrence

    container = _container()
    run_record, _etag = blob_store.get_json(container, f"runs/{run_id}/run.json")
    if run_record is None:
        return None
    run = _patch_run_from_dict(run_record)

    history = historical_cluster_keys(run_id)
    cluster_dicts = blob_store.list_json(container, f"runs/{run_id}/clusters/")

    entries = []
    for cr in cluster_dicts:
        rca_result_dict = cr.get("rca_result")
        if rca_result_dict is None:
            continue
        cluster = Cluster(
            cluster_id=cr["cluster_id"],
            run_id=cr["run_id"],
            cluster_key=cr["cluster_key"],
            fingerprint=Fingerprint(**cr["fingerprint_json"]),
            members=[ClusterMember(**m) for m in cr["members_json"]],
            representative_vm_id=cr["representative_vm_id"],
        )
        result = RCAResult.model_validate(rca_result_dict["result_json"])
        recurrence = compute_recurrence(cr["cluster_key"], history)
        entries.append(
            ClusterReportEntry(
                cluster=cluster,
                result=result,
                recurrence_badge=recurrence.badge,
                consecutive_cycles=recurrence.consecutive_cycles,
                first_occurrence_note=recurrence.first_occurrence_note,
            )
        )

    entries.sort(key=lambda e: -e.cluster.size)
    total_failed = sum(e.cluster.size for e in entries)
    unresolved = sum(e.cluster.size for e in entries if e.result.cause_family == CauseFamily.UNRESOLVED)
    repeat_offenders = sum(1 for e in entries if e.recurrence_badge)

    machine_dicts = blob_store.list_json(container, f"runs/{run_id}/machines/")
    outcomes_by_vm_id = {m["vm_id"]: m for m in machine_dicts}

    machine_rows = []
    for e in entries:
        has_immediate_fix = bool(e.result.remediation and e.result.remediation.immediate_fix)
        for m in e.cluster.members:
            rec = outcomes_by_vm_id.get(m.vm_id)
            outcome = (
                PatchOutcome(
                    status=rec["status"],
                    error_code=rec.get("error_code"),
                    error_message=rec.get("error_message"),
                    error_details=rec.get("error_details_json") or [],
                    packages_failed=rec.get("packages_failed_json", []),
                    kbs_failed=rec.get("kbs_failed_json", []),
                    reboot_status=rec.get("reboot_status"),
                    started_at=datetime.fromisoformat(rec["started_at"]) if rec.get("started_at") else None,
                    ended_at=datetime.fromisoformat(rec["ended_at"]) if rec.get("ended_at") else None,
                    window_minutes=rec.get("window_minutes"),
                )
                if rec is not None
                else None
            )
            has_extension_finding = bool(
                rec is not None
                and any(f.get("status") in ("error", "warning") for f in (rec.get("patch_extension_status_json") or []))
            )
            has_azure_error_detail = bool(rec is not None and (rec.get("error_details_json") or []))
            machine_rows.append(
                MachineRow(
                    vm_id=m.vm_id,
                    vm_name=m.vm_name,
                    cluster_id=e.cluster.cluster_id,
                    cause_family=e.result.cause_family,
                    title=e.result.title,
                    confidence=e.result.confidence,
                    is_actionable=e.result.is_actionable,
                    has_immediate_fix=has_immediate_fix,
                    outcome=outcome,
                    has_extension_finding=has_extension_finding,
                    has_azure_error_detail=has_azure_error_detail,
                )
            )

    return FleetReport(
        run=run,
        total_machines=run_record["total_machines"],
        total_failed=total_failed,
        total_clusters=len(entries),
        entries=entries,
        machine_rows=machine_rows,
        unresolved_count=unresolved,
        repeat_offender_count=repeat_offenders,
    )


def _previous_completed_run(run_record: dict) -> dict | None:
    from culprit.db.models import RunStage

    index, _etag = blob_store.get_json(_container(), _INDEX_PATH)
    if index is None:
        return None
    recency = _recency(run_record)
    candidates = [
        e
        for e in index.get("entries", [])
        if e["scope_name"] == run_record["scope_name"]
        and e["stage"] == RunStage.COMPLETE.value
        and _recency(e) < recency
    ]
    if not candidates:
        return None
    candidates.sort(key=_recency, reverse=True)
    prev_record, _etag = blob_store.get_json(_container(), f"runs/{candidates[0]['run_id']}/run.json")
    return prev_record


def compute_trend(run_id: str, current_report=None):
    from culprit.models.report import FleetTrend

    run_record, _etag = blob_store.get_json(_container(), f"runs/{run_id}/run.json")
    if run_record is None:
        return None
    previous = _previous_completed_run(run_record)
    if previous is None:
        return None
    previous_report = _load_fleet_report_core(previous["run_id"])
    if previous_report is None:
        return None
    if current_report is None:
        current_report = _load_fleet_report_core(run_id)
    if current_report is None:
        return None
    return FleetTrend(
        previous_run_id=previous["run_id"],
        previous_total_failed=previous_report.total_failed,
        previous_compliance_pct=previous_report.compliance_pct,
        previous_repeat_offender_count=previous_report.repeat_offender_count,
        failed_delta=current_report.total_failed - previous_report.total_failed,
        compliance_delta_pct=round(current_report.compliance_pct - previous_report.compliance_pct, 1),
    )


def load_fleet_report(run_id: str):
    report = _load_fleet_report_core(run_id)
    if report is None:
        return None
    trend = compute_trend(run_id, current_report=report)
    return report.model_copy(update={"trend": trend})


# ── Installation report ──────────────────────────────────────────────────

def save_installation_report(run_id: str, rows: list, excluded_count: int) -> dict:
    from culprit.models.installation_report import InstallationStatus

    succeeded = sum(1 for r in rows if r.status == InstallationStatus.SUCCEEDED)
    failed = sum(1 for r in rows if r.status == InstallationStatus.FAILED)
    unresponsive = sum(1 for r in rows if r.status == InstallationStatus.UNRESPONSIVE_OR_SHUTDOWN)
    record = {
        "run_id": run_id,
        "rows_json": [r.model_dump(mode="json") for r in rows],
        "succeeded_count": succeeded,
        "failed_count": failed,
        "unresponsive_count": unresponsive,
        "excluded_count": excluded_count,
        "total_count": len(rows) + excluded_count,
    }
    blob_store.put_json(_container(), f"runs/{run_id}/installation_report.json", record)
    return record


def installation_report_exists(run_id: str) -> bool:
    record, _etag = blob_store.get_json(_container(), f"runs/{run_id}/installation_report.json")
    return record is not None


def load_installation_report(run_id: str):
    from culprit.models.installation_report import InstallationOutcomeRow, InstallationReport

    container = _container()
    run_record, _etag = blob_store.get_json(container, f"runs/{run_id}/run.json")
    if run_record is None:
        return None
    record, _etag = blob_store.get_json(container, f"runs/{run_id}/installation_report.json")
    if record is None:
        return None
    return InstallationReport(
        run=_patch_run_from_dict(run_record),
        rows=[InstallationOutcomeRow.model_validate(r) for r in record["rows_json"]],
        excluded_count=record["excluded_count"],
    )


# ── Pre-flight findings (wholesale-replaced every scan) ─────────────────

def save_preflight_findings(findings: list) -> None:
    blob_store.put_json(_container(), "preflight_findings.json", {"findings": [f.model_dump(mode="json") for f in findings]})


def latest_preflight_findings() -> list:
    from culprit.models.preflight import PreflightFinding

    record, _etag = blob_store.get_json(_container(), "preflight_findings.json")
    if record is None:
        return []
    return [
        PreflightFinding.model_validate(f)
        for f in sorted(record["findings"], key=lambda f: f["machine"]["vm_name"])
    ]
