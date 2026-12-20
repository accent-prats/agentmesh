"""Thin repository layer over the SQLAlchemy models - keeps the
orchestrator and API routes from hand-writing queries, and is the one
place that knows how domain models (Cluster, RCAResult, Verdict) map to
rows."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from culprit.db.models import (
    ClusterRecord,
    EmailLogRecord,
    InstallationReportRecord,
    MachineOutcomeRecord,
    PreflightFindingRecord,
    PromotionGateChangeRecord,
    RCAResultRecord,
    RemediationActionRecord,
    RunRecord,
    RunStage,
    SettingsRecord,
    VerdictRecord,
)
from culprit.models.cluster import Cluster
from culprit.models.evidence import EvidenceBundle
from culprit.models.patch_run import PatchRun, RunSummary
from culprit.models.rca import RCAResult
from culprit.models.remediation import RemediationLogEntry, RemediationMachineResult
from culprit.models.taxonomy import CauseFamily
from culprit.models.verdict import Verdict, VerdictValue

# "How recently was this run actually triggered" - NOT `started_at` alone,
# which is the evidence-collection window's own start
# (`window_end - window_hours`, pipeline/live_run.py) and can be days in
# the past for a caller-chosen large lookback window. Found 2026-10-18
# from a real production report: a live run given a large "Hours back"
# sorted as *older* than a previous run with a smaller window, despite
# having just been triggered - it disappeared off the Runs list (capped,
# unpaginated) and was skipped by the dashboard's "latest run"/trend/
# previous-cycle-comparison queries, all of which order by this same
# recency concept. `created_at` (set once, in save_run(), never touched
# again) is the real fix; COALESCE falls back to `started_at` only for
# rows an already-deployed database wrote before this column existed -
# the usual ALTER-TABLE-has-no-data-side-default gotcha, same as
# patch_extension_status_json/timeline_json before it. Every query below
# that means "most recently triggered" uses this, not `started_at` alone -
# including `historical_cluster_keys()`, which was originally left as a
# deliberate exception under the (incorrect) theory that it's comparing
# evidence-window chronology rather than trigger order; a 2026-10-18 review
# caught that its caller (advisor.compute_recurrence()) needs genuine
# trigger-order "previous cycles," so it was switched to this too - see
# that function's own docstring for the full story.
_RUN_RECENCY = func.coalesce(RunRecord.created_at, RunRecord.started_at)


def save_run(session: Session, run: PatchRun, stage: RunStage = RunStage.STARTED) -> RunRecord:
    record = session.get(RunRecord, run.run_id)
    if record is None:
        record = RunRecord(
            run_id=run.run_id,
            maintenance_configuration_id=run.maintenance_configuration_id,
            subscription_id=run.subscription_id,
            scope_name=run.scope_name,
            trigger_mode=run.trigger_mode.value,
            started_at=run.started_at,
            # Set once, here, at the moment this row is first created -
            # never touched by the `else` branch below (a later
            # save_run() call for the same run_id only updates `stage`),
            # so this stays "when was this run actually triggered"
            # regardless of how large a lookback window it was given.
            created_at=datetime.now(timezone.utc),
            total_machines=run.total_machines,
            stage=stage.value,
        )
        session.add(record)
    else:
        record.stage = stage.value
    session.commit()
    return record


def update_run_stage(session: Session, run_id: str, stage: RunStage, **fields) -> None:
    record = session.get(RunRecord, run_id)
    if record is None:
        return
    record.stage = stage.value
    for k, v in fields.items():
        setattr(record, k, v)
    session.commit()


def save_cluster(session: Session, cluster: Cluster) -> ClusterRecord:
    record = session.get(ClusterRecord, cluster.cluster_id)
    if record is None:
        record = ClusterRecord(
            cluster_id=cluster.cluster_id,
            run_id=cluster.run_id,
            cluster_key=cluster.cluster_key,
            size=cluster.size,
            representative_vm_id=cluster.representative_vm_id,
            fingerprint_json=cluster.fingerprint.model_dump(mode="json"),
            members_json=[m.model_dump(mode="json") for m in cluster.members],
        )
        session.add(record)
        session.commit()
    return record


def save_rca_result(session: Session, result: RCAResult, consecutive_cycles: int = 1) -> RCAResultRecord:
    record = session.get(RCAResultRecord, result.cluster_id)
    payload = result.model_dump(mode="json")
    if record is None:
        record = RCAResultRecord(
            cluster_id=result.cluster_id,
            cause_family=result.cause_family.value,
            origin=result.origin.value,
            confidence=result.confidence,
            result_json=payload,
            consecutive_cycles=consecutive_cycles,
        )
        session.add(record)
    else:
        record.cause_family = result.cause_family.value
        record.origin = result.origin.value
        record.confidence = result.confidence
        record.result_json = payload
        record.consecutive_cycles = consecutive_cycles
    session.commit()
    return record


# Caps how much of EvidenceBundle.timeline gets persisted per machine -
# same reasoning as every new collector parser's own
# MAX_ANOMALY_EVENTS_PER_SECTION cap this session (bounded row size,
# bounded machine-page render time), applied once more at the point this
# data crosses from transient to persisted. The most recent N by
# timestamp, not the first N - closer to the failure is generally the
# more relevant end of a long timeline.
_MAX_PERSISTED_TIMELINE_EVENTS = 50


def save_machine_outcomes(session: Session, run_id: str, cluster_key: str, bundles: list[EvidenceBundle]) -> None:
    """Upserts one row per bundle, keyed on MachineOutcomeRecord's real
    composite primary key (run_id, vm_id) - the same get-or-create shape
    `save_cluster`/`save_rca_result` already use, and for the same
    reason: the demo scenario's fixed RUN_ID means `POST /runs/demo`
    re-diagnoses the same run_id on every call, and a blind insert here
    would leave duplicate rows per machine (a real bug this replaced -
    see MachineOutcomeRecord's docstring)."""
    for bundle in bundles:
        record = session.get(MachineOutcomeRecord, (run_id, bundle.machine.vm_id))
        if record is None:
            record = MachineOutcomeRecord(run_id=run_id, vm_id=bundle.machine.vm_id)
            session.add(record)
        record.vm_name = bundle.machine.vm_name
        record.cluster_key = cluster_key
        record.status = bundle.outcome.status
        record.error_code = bundle.outcome.error_code
        record.error_message = bundle.outcome.error_message
        record.packages_failed_json = bundle.outcome.packages_failed
        record.kbs_failed_json = bundle.outcome.kbs_failed
        record.reboot_status = bundle.outcome.reboot_status
        record.started_at = bundle.outcome.started_at
        record.ended_at = bundle.outcome.ended_at
        record.window_minutes = bundle.outcome.window_minutes
        record.collection_gaps_json = bundle.collection_gaps
        record.patch_extension_status_json = bundle.patch_extension_status
        record.error_details_json = [d.model_dump() for d in bundle.outcome.error_details]
        record.timeline_json = [
            e.model_dump(mode="json") for e in bundle.timeline_sorted()[-_MAX_PERSISTED_TIMELINE_EVENTS:]
        ]
        record.checks_performed_json = bundle.checks_performed
        record.checks_unavailable_json = bundle.checks_unavailable
        record.sources_attempted_json = [s.value for s in bundle.sources_attempted]
        record.checks_finding_counts_json = bundle.checks_finding_counts
    session.commit()


def historical_cluster_keys(session: Session, before_run_id: str, limit: int = 12) -> list[list[str]]:
    """Cluster keys seen in previous runs, most-recent-*triggered*-first -
    what advisor.compute_recurrence() needs to detect a repeat offender.

    Was deliberately ordered/filtered by bare `started_at` (the evidence-
    collection window's start) until 2026-10-18 review caught that this
    doesn't hold up: compute_recurrence() walks this list counting
    *consecutive triggered cycles* ("a cause that vanished for two cycles
    and came back is a new incident, not a running streak") - a genuinely
    trigger-order concept, same as every other "most recent run(s)" query
    in this file. Given a large "Hours back" window on `run` itself (the
    exact scenario _RUN_RECENCY exists for), bare `started_at` pushes
    `run.started_at` far into the past, which would wrongly exclude
    genuinely more-recent prior runs from `WHERE started_at < run.started_at`
    entirely - silently breaking repeat-offender detection for the same
    trigger condition _RUN_RECENCY was built to fix everywhere else."""
    run = session.get(RunRecord, before_run_id)
    if run is None:
        return []
    run_recency = run.created_at or run.started_at
    stmt = (
        select(RunRecord)
        .where(_RUN_RECENCY < run_recency)
        .order_by(_RUN_RECENCY.desc())
        .limit(limit)
    )
    prior_runs = session.execute(stmt).scalars().all()
    out = []
    for prior in prior_runs:
        keys_stmt = select(ClusterRecord.cluster_key).where(ClusterRecord.run_id == prior.run_id)
        out.append(list(session.execute(keys_stmt).scalars().all()))
    return out


def save_verdict(session: Session, verdict: Verdict) -> VerdictRecord:
    record = VerdictRecord(
        cluster_id=verdict.cluster_id,
        cause_family=verdict.cause_family.value,
        verdict=verdict.verdict.value,
        reviewer=verdict.reviewer,
        reviewed_at=verdict.reviewed_at,
        correction_note=verdict.correction_note,
    )
    session.add(record)
    session.commit()
    return record


def _patch_run_from_record(run_record: RunRecord) -> PatchRun:
    """The one place a `RunRecord` row becomes a `PatchRun` model - shared
    by `_load_fleet_report_core` and `load_installation_report`, promoted
    2026-10-15 once the installation-report feature needed the identical
    conversion rather than a second copy of it."""
    return PatchRun(
        run_id=run_record.run_id,
        maintenance_configuration_id=run_record.maintenance_configuration_id,
        subscription_id=run_record.subscription_id,
        scope_name=run_record.scope_name,
        started_at=run_record.started_at,
        ended_at=run_record.ended_at,
        total_machines=run_record.total_machines,
    )


def _load_fleet_report_core(session: Session, run_id: str):
    """The actual reconstruction, with no trend attached - split out from
    `load_fleet_report` purely so trend computation (which needs to load
    the *previous* run's report) doesn't recursively attach a trend to
    that previous report too."""
    from culprit.models.cluster import Cluster, ClusterMember, Fingerprint
    from culprit.models.evidence import PatchOutcome
    from culprit.models.report import ClusterReportEntry, FleetReport, MachineRow
    from culprit.pipeline.advisor import compute_recurrence

    run_record = session.get(RunRecord, run_id)
    if run_record is None:
        return None

    run = _patch_run_from_record(run_record)

    history = historical_cluster_keys(session, run_id)
    entries = []
    for cr in run_record.clusters:
        cluster = Cluster(
            cluster_id=cr.cluster_id,
            run_id=cr.run_id,
            cluster_key=cr.cluster_key,
            fingerprint=Fingerprint(**cr.fingerprint_json),
            members=[ClusterMember(**m) for m in cr.members_json],
            representative_vm_id=cr.representative_vm_id,
        )
        if cr.rca_result is None:
            continue
        result = RCAResult.model_validate(cr.rca_result.result_json)
        recurrence = compute_recurrence(cr.cluster_key, history)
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
    from culprit.models.taxonomy import CauseFamily

    unresolved = sum(e.cluster.size for e in entries if e.result.cause_family == CauseFamily.UNRESOLVED)
    repeat_offenders = sum(1 for e in entries if e.recurrence_badge)

    # One query for the whole run, not one per machine - get_machine_detail
    # does this same MachineOutcomeRecord join per machine for the
    # single-machine page, which is fine there (one machine per request)
    # but would be an N+1 query here (one fleet report can cover hundreds
    # of machines).
    outcomes_by_vm_id = {
        rec.vm_id: rec
        for rec in session.execute(select(MachineOutcomeRecord).where(MachineOutcomeRecord.run_id == run_id)).scalars()
    }

    machine_rows = []
    for e in entries:
        has_immediate_fix = bool(e.result.remediation and e.result.remediation.immediate_fix)
        for m in e.cluster.members:
            rec = outcomes_by_vm_id.get(m.vm_id)
            outcome = (
                PatchOutcome(
                    status=rec.status,
                    error_code=rec.error_code,
                    error_message=rec.error_message,
                    error_details=rec.error_details_json or [],
                    packages_failed=rec.packages_failed_json,
                    kbs_failed=rec.kbs_failed_json,
                    reboot_status=rec.reboot_status,
                    started_at=rec.started_at,
                    ended_at=rec.ended_at,
                    window_minutes=rec.window_minutes,
                )
                if rec is not None
                else None
            )
            has_extension_finding = bool(
                rec is not None
                and any(f.get("status") in ("error", "warning") for f in (rec.patch_extension_status_json or []))
            )
            has_azure_error_detail = bool(rec is not None and (rec.error_details_json or []))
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
        total_machines=run_record.total_machines,
        total_failed=total_failed,
        total_clusters=len(entries),
        entries=entries,
        machine_rows=machine_rows,
        unresolved_count=unresolved,
        repeat_offender_count=repeat_offenders,
    )


def _previous_completed_run(session: Session, run_record: RunRecord) -> RunRecord | None:
    """"Previous" means the last run *triggered* before this one, not the
    one with an earlier evidence-window start - a run given a large
    "Hours back" window has a `started_at` that can be chronologically
    before several genuinely-more-recent runs, which would otherwise make
    this pick the wrong baseline (or skip one it should have picked) for
    the "vs previous cycle" comparison. See _RUN_RECENCY's own comment."""
    run_recency = run_record.created_at or run_record.started_at
    stmt = (
        select(RunRecord)
        .where(
            RunRecord.scope_name == run_record.scope_name,
            _RUN_RECENCY < run_recency,
            RunRecord.stage == RunStage.COMPLETE.value,
        )
        .order_by(_RUN_RECENCY.desc())
        .limit(1)
    )
    return session.execute(stmt).scalars().first()


def compute_trend(session: Session, run_id: str, current_report=None):
    """The prior-cycle comparison for the same scope_name (proposal
    Section 8: "trend against previous cycles"). None when there's no
    earlier *completed* run to compare against - an in-progress or failed
    prior run isn't a fair baseline, so it's skipped rather than compared
    against.

    `current_report`, if the caller already has one (as `load_fleet_report`
    always does), is reused instead of reconstructing the exact same
    run's clusters/RCAResults a second time just to read two scalars off
    it - found 2026-10-16 while removing a *different*, dashboard-only
    redundancy; this one benefits every caller, including the fleet
    report page, since the value is identical either way, just cheaper
    to get. The previous run still needs its own reconstruction -
    repeat_offender_count has no cheaper equivalent (it isn't a plain
    column anywhere)."""
    from culprit.models.report import FleetTrend

    run_record = session.get(RunRecord, run_id)
    if run_record is None:
        return None
    previous = _previous_completed_run(session, run_record)
    if previous is None:
        return None
    previous_report = _load_fleet_report_core(session, previous.run_id)
    if previous_report is None:
        return None

    if current_report is None:
        current_report = _load_fleet_report_core(session, run_id)
    if current_report is None:
        return None

    return FleetTrend(
        previous_run_id=previous.run_id,
        previous_total_failed=previous_report.total_failed,
        previous_compliance_pct=previous_report.compliance_pct,
        previous_repeat_offender_count=previous_report.repeat_offender_count,
        failed_delta=current_report.total_failed - previous_report.total_failed,
        compliance_delta_pct=round(current_report.compliance_pct - previous_report.compliance_pct, 1),
    )


def load_fleet_report(session: Session, run_id: str):
    """Reconstruct a FleetReport purely from persisted rows, with its
    cycle-over-cycle trend attached - what the API layer uses to serve a
    report after the process that ran the pipeline has exited, without
    needing the in-memory PipelineOutput."""
    report = _load_fleet_report_core(session, run_id)
    if report is None:
        return None
    trend = compute_trend(session, run_id, current_report=report)
    return report.model_copy(update={"trend": trend})


def latest_completed_run_id(session: Session) -> str | None:
    """The single most recent RunStage.COMPLETE run, across every
    scope_name - unlike `_previous_completed_run`, this needs no existing
    run to compare against (the Console dashboard's starting point: "what
    should it show with nothing else to go on"). None when nothing has
    ever completed yet."""
    stmt = (
        select(RunRecord.run_id)
        .where(RunRecord.stage == RunStage.COMPLETE.value)
        .order_by(_RUN_RECENCY.desc())
        .limit(1)
    )
    return session.execute(stmt).scalars().first()


def compliance_trend(session: Session, scope_name: str, limit: int = 10):
    """The last `limit` completed runs for one scope_name, oldest first
    (left-to-right charting order) - the Console dashboard's trend line.

    Deliberately NOT built on `_load_fleet_report_core`/`compute_trend`
    (which reconstruct every Cluster and RCAResult just to read two
    scalars) - total_machines/failed_machines are plain columns already
    on RunRecord, so this is a single flat query with no cluster walk at
    all, cheap enough to run for N points instead of the 1 `compute_trend`
    needs."""
    from culprit.models.dashboard import ComplianceTrendPoint

    stmt = (
        select(RunRecord)
        .where(RunRecord.scope_name == scope_name, RunRecord.stage == RunStage.COMPLETE.value)
        .order_by(_RUN_RECENCY.desc())
        .limit(limit)
    )
    records = session.execute(stmt).scalars().all()
    points = [
        ComplianceTrendPoint(
            run_id=r.run_id,
            started_at=r.started_at,
            failed_machines=r.failed_machines,
            compliance_pct=round(100.0 * (r.total_machines - r.failed_machines) / r.total_machines, 1)
            if r.total_machines
            else 100.0,
        )
        for r in records
    ]
    points.reverse()  # the query above is newest-first (for LIMIT to keep the *latest* N); charting wants oldest-first
    return points


def top_causes(session: Session, run_id: str | list[str], limit: int = len(CauseFamily)):
    """Which cause families account for the most failed machines, ranked -
    the Console dashboard's "what's actually breaking things" list. A
    cheap aggregate over RCAResultRecord.cause_family (its own indexed
    column) and ClusterRecord.size - no RCAResult.model_validate, no
    title/remediation/evidence read at all, since only the label and a
    count are needed here.

    `run_id` accepts either one run (the original, still-used-by-tests
    shape) or a list of them - found 2026-10-18 reviewing a real
    screenshot: scoping this to only the single latest run meant a
    healthy cycle with zero failures showed "No diagnosed causes this
    cycle" right next to a Compliance Trend chart confidently showing 10
    cycles of history, an inconsistent and often-empty pairing. Summing
    over the same multi-run window the trend chart already fetched (see
    build_dashboard_summary) makes the two cards tell one coherent story
    instead of two different timeframes sitting side by side.

    `limit` defaults to every possible CauseFamily value (11, as of this
    writing) - there is no pathological case to truncate against (a run
    can never have more distinct cause families than the enum has
    values), and silently cutting off the smallest one looked actively
    wrong next to the dashboard's own "N distinct causes" stat tile
    (found 2026-10-15 reviewing the dashboard with the demo scenario's
    6-cause run showing only 5 rows)."""
    from culprit.models.dashboard import CauseBreakdownEntry

    run_ids = [run_id] if isinstance(run_id, str) else run_id
    stmt = (
        select(RCAResultRecord.cause_family, func.sum(ClusterRecord.size))
        .join(ClusterRecord, ClusterRecord.cluster_id == RCAResultRecord.cluster_id)
        .where(ClusterRecord.run_id.in_(run_ids))
        .group_by(RCAResultRecord.cause_family)
        .order_by(func.sum(ClusterRecord.size).desc())
        .limit(limit)
    )
    return [CauseBreakdownEntry(cause_family=CauseFamily(family), machines=machines) for family, machines in session.execute(stmt).all()]


def build_dashboard_summary(session: Session):
    """Everything the Console page's dashboard needs, in one call - see
    models/dashboard.py::DashboardSummary for what each piece means and
    why "no completed runs yet" isn't an error.

    Uses `_load_fleet_report_core` directly, not `load_fleet_report` -
    deliberately skips `compute_trend` (which would reconstruct the
    *previous* run's clusters/RCAResults purely to compute
    previous_repeat_offender_count, a number this dashboard never shows -
    see DashboardSummary's own docstring). failed_delta/compliance_delta_pct
    are read off compliance_trend's own last two points instead, which
    were already fetched for the chart at effectively no extra cost."""
    from culprit.models.dashboard import DashboardSummary

    run_id = latest_completed_run_id(session)
    if run_id is None:
        return DashboardSummary()

    latest_run = _load_fleet_report_core(session, run_id)
    trend = compliance_trend(session, latest_run.run.scope_name)
    # Same run set the trend chart already fetched (last N completed runs
    # for this scope_name), not just the single latest one - see
    # top_causes' own docstring for why. Reusing trend's own run_ids means
    # no second query to re-derive which runs count as "the last N
    # cycles", and the two cards can never silently disagree on scope.
    causes = top_causes(session, [p.run_id for p in trend] or run_id)

    failed_delta = compliance_delta_pct = None
    if len(trend) >= 2:
        failed_delta = trend[-1].failed_machines - trend[-2].failed_machines
        compliance_delta_pct = round(trend[-1].compliance_pct - trend[-2].compliance_pct, 1)

    return DashboardSummary(
        latest_run=latest_run,
        compliance_trend=trend,
        top_causes=causes,
        failed_delta=failed_delta,
        compliance_delta_pct=compliance_delta_pct,
    )


@dataclass
class MachineDetail:
    """get_machine_detail()'s return shape - a dataclass rather than a bare
    tuple since 2026-10-19, specifically because that tuple's arity had
    already silently grown twice (6->7->8 fields across three separate
    rounds this app has been through) and each growth broke every existing
    positional-unpacking call site in a way a reviewer had to catch by
    hand. A new field is now a new named attribute, not a new blind
    position every caller has to count out - see the fields' own
    docstrings below (mirroring each one's original tuple-position
    comment) for what each one means and when it's empty vs. populated."""

    cluster: Any
    member: Any
    result: Any
    # None for runs diagnosed before MachineOutcomeRecord existed - not an error.
    outcome: Any
    collection_gaps: list[str]
    patch_extension_status: list[dict]
    # The capped, chronological slice of raw TimelineEvent dicts
    # save_machine_outcomes persisted (see _MAX_PERSISTED_TIMELINE_EVENTS) -
    # left as raw dicts, not reconstructed into TimelineEvent objects,
    # matching collection_gaps/patch_extension_status's own untyped-dict
    # convention; reporting/evidence_timeline_view.py interprets their shape.
    timeline: list[dict]
    # Plain human-readable check names from EvidenceBundle.checks_performed
    # (added 2026-10-19) - see its own docstring.
    checks_performed: list[str]
    # The counterpart to checks_performed - checks whose command wasn't
    # available on this VM (EvidenceBundle.checks_unavailable).
    checks_unavailable: list[str]
    # Plain Source.value strings for every source this run's collection
    # fan-out actually dispatched a collector for (EvidenceBundle.
    # sources_attempted) - lets the reporting layer tell "attempted,
    # nothing found" apart from "never configured" for optional sources
    # like Datadog/Azure Monitor.
    sources_attempted: list[str]
    # Each guest check's TRUE, uncapped event count from this run, keyed by
    # the same label as checks_performed (EvidenceBundle.
    # checks_finding_counts) - added by review 2026-10-19 specifically
    # because `timeline` above is capped and could otherwise make a
    # genuine finding silently read as "no issues found."
    checks_finding_counts: dict[str, int]


def get_machine_detail(session: Session, run_id: str, vm_name: str) -> MachineDetail | None:
    """One machine's own record within a run - its cluster, its deviation
    from that cluster's representative member (proposal Section 8: the
    third, "Machine" altitude, "for the awkward machine that didn't fit
    its cluster"), the RCAResult diagnosed for its cluster, and its own
    `PatchOutcome`/collection gaps/patch extension status if this run saved
    one (see MachineOutcomeRecord - runs diagnosed before that table
    existed won't have one; `outcome` is None in that case, not an error).
    Returns a `MachineDetail`, or None if the run, or a member with this
    vm_name inside it, doesn't exist.

    Keyed by vm_name rather than vm_id (a full Azure resource ID, which
    contains slashes and can't be a clean URL path segment) - the same
    identifier culprit/api/routes_chat.py's ad-hoc "why did vm-x fail"
    queries already use to find a machine."""
    from culprit.models.cluster import Cluster, ClusterMember, Fingerprint
    from culprit.models.evidence import PatchOutcome

    run_record = session.get(RunRecord, run_id)
    if run_record is None:
        return None

    for cr in run_record.clusters:
        member = next((m for m in cr.members_json if m.get("vm_name", "").lower() == vm_name.lower()), None)
        if member is None:
            continue
        cluster = Cluster(
            cluster_id=cr.cluster_id,
            run_id=cr.run_id,
            cluster_key=cr.cluster_key,
            fingerprint=Fingerprint(**cr.fingerprint_json),
            members=[ClusterMember(**m) for m in cr.members_json],
            representative_vm_id=cr.representative_vm_id,
        )
        result = RCAResult.model_validate(cr.rca_result.result_json) if cr.rca_result else None

        outcome_record = session.get(MachineOutcomeRecord, (run_id, member["vm_id"]))
        outcome = None
        collection_gaps: list[str] = []
        patch_extension_status: list[dict] = []
        timeline: list[dict] = []
        checks_performed: list[str] = []
        checks_unavailable: list[str] = []
        sources_attempted: list[str] = []
        checks_finding_counts: dict[str, int] = {}
        if outcome_record is not None:
            outcome = PatchOutcome(
                status=outcome_record.status,
                error_code=outcome_record.error_code,
                error_message=outcome_record.error_message,
                error_details=outcome_record.error_details_json or [],
                packages_failed=outcome_record.packages_failed_json,
                kbs_failed=outcome_record.kbs_failed_json,
                reboot_status=outcome_record.reboot_status,
                started_at=outcome_record.started_at,
                ended_at=outcome_record.ended_at,
                window_minutes=outcome_record.window_minutes,
            )
            collection_gaps = outcome_record.collection_gaps_json
            # `or []`, not a bare read - a row written before this column
            # existed reads back as None (ALTER TABLE ADD COLUMN has no
            # data-side default for pre-existing rows; the ORM's
            # default=list only applies to new INSERTs), and this is the
            # one place that raw value reaches a caller outside this
            # module, so it's normalized here rather than trusting every
            # future consumer to re-derive the same `or []` guard.
            patch_extension_status = outcome_record.patch_extension_status_json or []
            timeline = outcome_record.timeline_json or []
            checks_performed = outcome_record.checks_performed_json or []
            checks_unavailable = outcome_record.checks_unavailable_json or []
            sources_attempted = outcome_record.sources_attempted_json or []
            checks_finding_counts = outcome_record.checks_finding_counts_json or {}

        return MachineDetail(
            cluster=cluster, member=ClusterMember(**member), result=result, outcome=outcome,
            collection_gaps=collection_gaps, patch_extension_status=patch_extension_status,
            timeline=timeline, checks_performed=checks_performed, checks_unavailable=checks_unavailable,
            sources_attempted=sources_attempted, checks_finding_counts=checks_finding_counts,
        )

    return None


def list_runs(session: Session, limit: int = 50) -> list[RunSummary]:
    """Every run Culprit has diagnosed, most recent first - "which update
    jobs is Culprit monitoring" (the Runs list page). `total_clusters`
    counts however many distinct causes that run collapsed its failures
    into; `failed_machines` is the count `Pipeline.run()` recorded at
    RunStage.COMPLETE, not recomputed here."""
    records = session.execute(
        select(RunRecord).order_by(_RUN_RECENCY.desc()).limit(limit)
    ).scalars().all()
    return [
        RunSummary(
            run_id=r.run_id,
            scope_name=r.scope_name,
            maintenance_configuration_id=r.maintenance_configuration_id,
            trigger_mode=r.trigger_mode,
            stage=r.stage,
            started_at=r.started_at,
            ended_at=r.ended_at,
            created_at=r.created_at,
            total_machines=r.total_machines,
            failed_machines=r.failed_machines,
            total_clusters=len(r.clusters),
        )
        for r in records
    ]


def get_rca_result(session: Session, cluster_id: str):
    """The (cluster_key, RCAResult) pair for a cluster_id, or None if it
    doesn't exist - used by the verdict route to turn a confirmed-correct
    verdict into a resolved-incident retrieval document (proposal Section
    7: "every RCA an engineer confirms becomes a retrieval target"),
    which needs the cluster_key (stable across runs), not the cluster_id
    (unique to the run it was diagnosed in)."""
    cluster_record = session.get(ClusterRecord, cluster_id)
    if cluster_record is None or cluster_record.rca_result is None:
        return None
    result = RCAResult.model_validate(cluster_record.rca_result.result_json)
    return cluster_record.cluster_key, result


def all_verdicts(session: Session) -> list[Verdict]:
    records = session.execute(select(VerdictRecord)).scalars().all()
    return [
        Verdict(
            cluster_id=r.cluster_id,
            cause_family=CauseFamily(r.cause_family),
            verdict=VerdictValue(r.verdict),
            reviewer=r.reviewer,
            reviewed_at=r.reviewed_at,
            correction_note=r.correction_note,
        )
        for r in records
    ]


# ── Remediation execution (Phase 2) ───────────────────────────────────────────

def get_cluster_with_result(session: Session, run_id: str, cluster_id: str):
    """The (Cluster, RCAResult) pair for a specific run's cluster, or None
    if either doesn't exist or the cluster doesn't actually belong to that
    run - used by the remediation execute route to load exactly what it
    needs to check eligibility and target real machines. Reuses the same
    ClusterMember(**m) deserialization already used by
    _load_fleet_report_core/get_machine_detail, so a change to
    ClusterMember's fields (e.g. the resource_group/subscription_id added
    for this feature) is picked up here automatically, no separate
    migration."""
    from culprit.models.cluster import ClusterMember, Fingerprint

    cluster_record = session.get(ClusterRecord, cluster_id)
    if cluster_record is None or cluster_record.run_id != run_id or cluster_record.rca_result is None:
        return None
    cluster = Cluster(
        cluster_id=cluster_record.cluster_id,
        run_id=cluster_record.run_id,
        cluster_key=cluster_record.cluster_key,
        fingerprint=Fingerprint(**cluster_record.fingerprint_json),
        members=[ClusterMember(**m) for m in cluster_record.members_json],
        representative_vm_id=cluster_record.representative_vm_id,
    )
    result = RCAResult.model_validate(cluster_record.rca_result.result_json)
    return cluster, result


def save_remediation_action(
    session: Session, *, run_id: str, cluster_id: str, cause_family: CauseFamily,
    action_type, requested_by: str, requested_at, result: RemediationMachineResult,
) -> RemediationActionRecord:
    """One row per targeted machine, success or failure - an append-only
    audit log (see RemediationActionRecord's own docstring for why this
    isn't an upsert-by-natural-key table)."""
    record = RemediationActionRecord(
        run_id=run_id,
        cluster_id=cluster_id,
        vm_id=result.vm_id,
        vm_name=result.vm_name,
        cause_family=cause_family.value,
        action_type=action_type.value,
        requested_by=requested_by,
        requested_at=requested_at,
        status=result.status.value,
        message=result.message,
    )
    session.add(record)
    session.commit()
    return record


def list_remediation_actions(session: Session, limit: int = 200) -> list[RemediationLogEntry]:
    """Every remediation action ever taken, most recent first - the
    audit log page. Capped at `limit`, same "already small, never
    paginated" convention as list_runs."""
    from culprit.models.remediation import RemediationActionType, RemediationStatus

    records = session.execute(
        select(RemediationActionRecord).order_by(RemediationActionRecord.requested_at.desc()).limit(limit)
    ).scalars().all()
    return [
        RemediationLogEntry(
            id=r.id,
            run_id=r.run_id,
            cluster_id=r.cluster_id,
            vm_id=r.vm_id,
            vm_name=r.vm_name,
            cause_family=CauseFamily(r.cause_family),
            action_type=RemediationActionType(r.action_type),
            requested_by=r.requested_by,
            requested_at=r.requested_at,
            status=RemediationStatus(r.status),
            message=r.message,
        )
        for r in records
    ]


# ── Precision gate settings ────────────────────────────────────────────────────
# The threshold/min_sample pair the remediation gate checks against
# (culprit/api/routes_remediation.py, culprit/models/verdict.py::
# FamilyPrecision.meets_promotion_bar) used to be fixed at process start
# from config.settings' env vars; these let it be tuned at runtime from the
# Settings screen instead, persisted as an append-only history
# (PromotionGateChangeRecord) rather than a single editable row - the
# current value is just the latest entry, so "what's it set to" and "who
# changed it and when" are always the same query, never two things that
# can drift out of sync.

def get_current_promotion_gate(session: Session) -> tuple[float, int]:
    """The gate's effective (threshold, min_sample) right now - the most
    recent saved change, or config.settings' env-var defaults if nothing
    has ever been saved. Read fresh on every call, same freshness
    discipline as every other promotion-bar check in this app - a value
    just saved from the Settings screen must take effect on the very next
    request, not after a restart."""
    from culprit import config as config_module

    row = session.execute(
        select(PromotionGateChangeRecord).order_by(PromotionGateChangeRecord.id.desc()).limit(1)
    ).scalar_one_or_none()
    if row is None:
        return config_module.settings.promotion_precision_threshold, config_module.settings.promotion_min_sample
    return row.threshold, row.min_sample


def save_promotion_gate_change(session: Session, *, threshold: float, min_sample: int, changed_by: str) -> PromotionGateChangeRecord:
    """The only function in this codebase that writes a
    PromotionGateChangeRecord. GateSettingsInput's own Field(ge=...)
    constraints already reject an out-of-floor value before its one
    current caller (routes_settings.py::put_gate_settings) ever reaches
    here - this check is defense in depth, not the primary gate, so a
    future second caller (an admin script, a bulk-import path) can't
    silently write a value weak enough to defeat the whole point of this
    table just by skipping the Pydantic boundary."""
    from culprit.models.settings import GATE_MIN_SAMPLE_FLOOR, GATE_THRESHOLD_FLOOR

    if not (GATE_THRESHOLD_FLOOR <= threshold <= 1.0):
        raise ValueError(f"threshold must be between {GATE_THRESHOLD_FLOOR} and 1.0, got {threshold}")
    if min_sample < GATE_MIN_SAMPLE_FLOOR:
        raise ValueError(f"min_sample must be >= {GATE_MIN_SAMPLE_FLOOR}, got {min_sample}")

    record = PromotionGateChangeRecord(
        changed_at=datetime.now(timezone.utc), changed_by=changed_by, threshold=threshold, min_sample=min_sample,
    )
    session.add(record)
    session.commit()
    return record


def list_promotion_gate_changes(session: Session, limit: int = 20) -> list[PromotionGateChangeRecord]:
    """Most recent first - the small audit list the Settings screen shows
    under the editable fields, same "already small, never paginated"
    convention as list_remediation_actions."""
    return list(
        session.execute(
            select(PromotionGateChangeRecord).order_by(PromotionGateChangeRecord.id.desc()).limit(limit)
        ).scalars().all()
    )


def gate_settings_view(session: Session):
    from culprit.models.settings import GateSettingsView

    row = session.execute(
        select(PromotionGateChangeRecord).order_by(PromotionGateChangeRecord.id.desc()).limit(1)
    ).scalar_one_or_none()
    if row is None:
        from culprit import config as config_module

        return GateSettingsView(
            threshold=config_module.settings.promotion_precision_threshold,
            min_sample=config_module.settings.promotion_min_sample,
            is_default=True,
        )
    return GateSettingsView(
        threshold=row.threshold, min_sample=row.min_sample, is_default=False,
        updated_at=row.changed_at, updated_by=row.changed_by,
    )


# ── Pre-flight predictions ─────────────────────────────────────────────────────
# Only the most recent scan is ever meaningful (proposal Section 10: this
# runs continuously between cycles) - each save wholesale replaces the
# previous scan's rows rather than accumulating a history.

def save_preflight_findings(session: Session, findings: list) -> None:
    from datetime import datetime, timezone

    session.execute(delete(PreflightFindingRecord))
    scanned_at = findings[0].scanned_at if findings else datetime.now(timezone.utc)
    for f in findings:
        session.add(
            PreflightFindingRecord(
                vm_id=f.machine.vm_id,
                vm_name=f.machine.vm_name,
                subscription_id=f.machine.subscription_id,
                cause_family=f.result.cause_family.value,
                scanned_at=f.scanned_at or scanned_at,
                finding_json=f.model_dump(mode="json"),
            )
        )
    session.commit()


def latest_preflight_findings(session: Session) -> list:
    from culprit.models.preflight import PreflightFinding

    records = session.execute(select(PreflightFindingRecord).order_by(PreflightFindingRecord.vm_name)).scalars().all()
    return [PreflightFinding.model_validate(r.finding_json) for r in records]


# ── Provider settings (Azure / Datadog) ───────────────────────────────────────
# The repository layer is deliberately the only place that touches
# culprit.security.crypto - every caller (routes_settings.py, api/deps.py's
# live-collector wiring) works with plain-text values in memory only,
# never with the stored ciphertext directly.

def get_settings_row(session: Session, provider: str) -> SettingsRecord | None:
    return session.get(SettingsRecord, provider)


def save_azure_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.AzureSettingsInput. A blank
    `client_secret` means 'leave whatever is already stored alone' - the
    settings form never re-sends a secret it didn't just receive from the
    user, so overwriting a real secret with an accidental blank would be a
    silent lockout. `clear_credentials` is the one deliberate exception -
    the settings screen's "Managed identity" radio sets it to actually
    forget a previously-saved secret on an explicit mode switch, rather
    than leaving it stored-but-unused forever."""
    from culprit.security.crypto import encrypt

    record = session.get(SettingsRecord, "azure")
    existing_secret_ciphertext = record.data_json.get("client_secret_ciphertext", "") if record else ""

    if cfg.client_secret:
        new_secret_ciphertext = encrypt(cfg.client_secret)
    elif cfg.clear_credentials:
        new_secret_ciphertext = ""
    else:
        new_secret_ciphertext = existing_secret_ciphertext

    data = {
        "subscription_ids": cfg.subscription_ids,
        "log_analytics_workspace_id": cfg.log_analytics_workspace_id,
        "tenant_id": cfg.tenant_id,
        "client_id": cfg.client_id,
        "client_secret_ciphertext": new_secret_ciphertext,
    }
    if record is None:
        record = SettingsRecord(provider="azure", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def save_datadog_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.DatadogSettingsInput. Same
    leave-alone-if-blank rule as `save_azure_settings` for api_key/app_key,
    applied independently (you can rotate the API key without re-entering
    the app key, and vice versa) - but the api_key/app_key pair and
    personal_access_token are mutually exclusive auth shapes, not three
    independent secrets: `use_personal_access_token` says which one the
    settings screen's toggle actually has active, so switching shapes
    forgets the inactive one's secret(s) instead of leaving them as
    orphaned ciphertext, while a blank field that belongs to the *active*
    shape still keeps the normal preserve-on-blank behavior (found
    2026-10-11 while adding PAT support - the same class of bug as
    Azure's clear_credentials, but bidirectional since there are two
    secretable shapes here instead of one)."""
    from culprit.security.crypto import encrypt

    record = session.get(SettingsRecord, "datadog")
    existing = record.data_json if record else {}

    if cfg.personal_access_token:
        pat_ciphertext = encrypt(cfg.personal_access_token)
    elif cfg.use_personal_access_token:
        pat_ciphertext = existing.get("personal_access_token_ciphertext", "")
    else:
        pat_ciphertext = ""

    if cfg.api_key:
        api_key_ciphertext = encrypt(cfg.api_key)
    elif not cfg.use_personal_access_token:
        api_key_ciphertext = existing.get("api_key_ciphertext", "")
    else:
        api_key_ciphertext = ""

    if cfg.app_key:
        app_key_ciphertext = encrypt(cfg.app_key)
    elif not cfg.use_personal_access_token:
        app_key_ciphertext = existing.get("app_key_ciphertext", "")
    else:
        app_key_ciphertext = ""

    data = {
        "site": cfg.site or "datadoghq.com",
        "api_key_ciphertext": api_key_ciphertext,
        "app_key_ciphertext": app_key_ciphertext,
        "personal_access_token_ciphertext": pat_ciphertext,
    }
    if record is None:
        record = SettingsRecord(provider="datadog", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def record_settings_test_result(session: Session, provider: str, ok: bool, message: str) -> None:
    """Upserts - a 'Test connection' can legitimately be run against values
    that were never saved (the settings screen tests before saving), so
    there may be no row yet. Recording nothing in that case would make the
    test button silently do nothing from the user's point of view."""
    record = session.get(SettingsRecord, provider)
    if record is None:
        record = SettingsRecord(provider=provider, data_json={})
        session.add(record)
    record.last_tested_at = datetime.now(timezone.utc)
    record.last_test_ok = ok
    record.last_test_message = message
    session.commit()


def load_azure_settings(session: Session):
    """Returns a fully decrypted `AzureSettingsInput` (secret in plain
    text, in memory only) for handing to a real Azure SDK call - used by
    the settings screen's 'Test connection' button and by
    api/deps.py::build_live_collectors, never persisted or logged.

    Falls back to the `CULPRIT_SUBSCRIPTION_IDS`/`CULPRIT_LOG_ANALYTICS_WORKSPACE_ID`
    env vars (culprit/config.py) only when nothing has ever been saved on
    the settings screen - once a row exists, the DB is authoritative and
    env vars are not consulted, so saving a blank subscription list on
    purpose behaves as "unconfigured", not "fall back silently"."""
    from culprit.config import settings as env_settings
    from culprit.models.settings import AzureSettingsInput
    from culprit.security.crypto import decrypt

    record = session.get(SettingsRecord, "azure")
    if record is None:
        return AzureSettingsInput(
            subscription_ids=list(env_settings.subscription_ids),
            log_analytics_workspace_id=env_settings.log_analytics_workspace_id,
        )
    d = record.data_json
    return AzureSettingsInput(
        subscription_ids=d.get("subscription_ids", []),
        log_analytics_workspace_id=d.get("log_analytics_workspace_id", ""),
        tenant_id=d.get("tenant_id", ""),
        client_id=d.get("client_id", ""),
        client_secret=decrypt(d.get("client_secret_ciphertext", "")),
    )


def load_datadog_settings(session: Session):
    from culprit.models.settings import DatadogSettingsInput
    from culprit.security.crypto import decrypt

    record = session.get(SettingsRecord, "datadog")
    if record is None:
        return DatadogSettingsInput()
    d = record.data_json
    return DatadogSettingsInput(
        site=d.get("site", "datadoghq.com"),
        api_key=decrypt(d.get("api_key_ciphertext", "")),
        app_key=decrypt(d.get("app_key_ciphertext", "")),
        personal_access_token=decrypt(d.get("personal_access_token_ciphertext", "")),
    )


def azure_settings_view(session: Session):
    from culprit.models.settings import AzureSettingsView

    record = session.get(SettingsRecord, "azure")
    if record is None:
        return AzureSettingsView()
    d = record.data_json
    return AzureSettingsView(
        subscription_ids=d.get("subscription_ids", []),
        log_analytics_workspace_id=d.get("log_analytics_workspace_id", ""),
        tenant_id=d.get("tenant_id", ""),
        client_id=d.get("client_id", ""),
        client_secret_configured=bool(d.get("client_secret_ciphertext")),
        # Subscription ids are the only thing every auth mode needs - a
        # service principal's secret is not, since blank tenant/client/secret
        # is a deliberate, complete configuration (managed identity; see
        # azure_auth.py::build_credential). Gating this on a saved secret
        # (found 2026-10-10) meant the settings screen showed "Not configured
        # yet." forever for a fully-working managed-identity setup.
        configured=bool(d.get("subscription_ids")),
        last_tested_at=record.last_tested_at,
        last_test_ok=record.last_test_ok,
        last_test_message=record.last_test_message,
    )


def load_schedule_settings(session: Session):
    """Returns the saved scheduled-run config, or - if nothing's ever been
    saved on /culprit/settings - the CULPRIT_SCHEDULER_ENABLED/
    CULPRIT_SCHEDULED_CRON env var defaults (culprit/config.py), same
    "DB is authoritative once a row exists, env vars only seed the very
    first read" convention as load_azure_settings. Read by main.py's
    lifespan handler to build the initial in-process scheduler, and by
    schedule_settings_view for the Settings screen."""
    from culprit.config import settings as env_settings
    from culprit.models.settings import ScheduleSettingsInput

    record = session.get(SettingsRecord, "schedule")
    if record is None:
        return ScheduleSettingsInput(enabled=env_settings.scheduler_enabled, cron_expression=env_settings.scheduled_cron)
    d = record.data_json
    return ScheduleSettingsInput(
        enabled=d.get("enabled", False),
        cron_expression=d.get("cron_expression", "0 4 * * *"),
        window_hours=d.get("window_hours", 192),
        scope_name=d.get("scope_name", "scheduled"),
    )


def save_schedule_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.ScheduleSettingsInput. No secrets
    here (unlike Azure/Datadog), so this is a plain overwrite - nothing to
    preserve-on-blank."""
    data = {
        "enabled": cfg.enabled,
        "cron_expression": cfg.cron_expression,
        "window_hours": cfg.window_hours,
        "scope_name": cfg.scope_name,
    }
    record = session.get(SettingsRecord, "schedule")
    if record is None:
        record = SettingsRecord(provider="schedule", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def schedule_settings_view(session: Session, scheduler=None):
    """`scheduler` is the live in-process APScheduler instance
    (app.state.scheduler - None whenever CULPRIT_SCHEDULER_ENABLED is off
    on this process). Its own next_run_time is the only honest source for
    "when does this actually fire next" - a saved cron expression alone
    doesn't say whether anything is actually listening to it right now."""
    from culprit.models.settings import ScheduleSettingsView

    cfg = load_schedule_settings(session)
    next_run_at = None
    if scheduler is not None:
        # Deferred: culprit.scheduler.cron imports apscheduler at module
        # level, so this must stay inside the "a live scheduler already
        # exists" branch - a non-None scheduler means apscheduler was
        # already successfully imported once, in main.py's lifespan, so
        # this is safe precisely when it's reached.
        from culprit.scheduler.cron import SCHEDULED_JOB_ID

        job = scheduler.get_job(SCHEDULED_JOB_ID)
        if job is not None:
            next_run_at = job.next_run_time
    return ScheduleSettingsView(
        enabled=cfg.enabled,
        cron_expression=cfg.cron_expression,
        window_hours=cfg.window_hours,
        scope_name=cfg.scope_name,
        scheduler_running=scheduler is not None,
        next_run_at=next_run_at,
    )


def load_display_timezone_settings(session: Session):
    """Which IANA timezone every report/console/email timestamp is
    rendered in - "UTC" (the pre-existing, hardcoded behavior) when
    nothing's ever been saved, same "DB authoritative once a row exists"
    convention as load_schedule_settings."""
    from culprit.models.settings import DisplayTimezoneSettingsInput

    record = session.get(SettingsRecord, "display_timezone")
    if record is None:
        return DisplayTimezoneSettingsInput()
    return DisplayTimezoneSettingsInput(timezone=record.data_json.get("timezone", "UTC"))


def save_display_timezone_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.DisplayTimezoneSettingsInput."""
    record = session.get(SettingsRecord, "display_timezone")
    if record is None:
        record = SettingsRecord(provider="display_timezone", data_json={"timezone": cfg.timezone})
        session.add(record)
    else:
        record.data_json = {"timezone": cfg.timezone}
    session.commit()
    return record


def display_timezone_settings_view(session: Session):
    from culprit.models.settings import DisplayTimezoneSettingsView

    cfg = load_display_timezone_settings(session)
    return DisplayTimezoneSettingsView(timezone=cfg.timezone)


def datadog_settings_view(session: Session):
    from culprit.models.settings import DatadogSettingsView

    record = session.get(SettingsRecord, "datadog")
    if record is None:
        return DatadogSettingsView()
    d = record.data_json
    return DatadogSettingsView(
        site=d.get("site", "datadoghq.com"),
        api_key_configured=bool(d.get("api_key_ciphertext")),
        app_key_configured=bool(d.get("app_key_ciphertext")),
        personal_access_token_configured=bool(d.get("personal_access_token_ciphertext")),
        # A PAT alone is a complete, working configuration - same reasoning
        # as Azure's configured fix (2026-10-10), this must not require the
        # *other* credential shape's secret to also be present.
        configured=bool(d.get("api_key_ciphertext") or d.get("personal_access_token_ciphertext")),
        last_tested_at=record.last_tested_at,
        last_test_ok=record.last_test_ok,
        last_test_message=record.last_test_message,
    )


# ── Email / SMTP settings ──────────────────────────────────────────────────────
# Same provider-row mechanism as Azure/Datadog above (SettingsRecord,
# provider="smtp") - blank password preserves whatever's already stored,
# same reasoning as save_azure_settings's own client_secret handling.

def save_smtp_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.SmtpSettingsInput."""
    from culprit.security.crypto import encrypt

    record = session.get(SettingsRecord, "smtp")
    existing_password_ciphertext = record.data_json.get("password_ciphertext", "") if record else ""

    password_ciphertext = encrypt(cfg.password) if cfg.password else existing_password_ciphertext

    data = {
        "host": cfg.host,
        "port": cfg.port,
        "username": cfg.username,
        "password_ciphertext": password_ciphertext,
        "encryption": cfg.encryption,
        "from_address": cfg.from_address,
        "from_name": cfg.from_name,
        "default_recipients": cfg.default_recipients,
    }
    if record is None:
        record = SettingsRecord(provider="smtp", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def load_smtp_settings(session: Session):
    """Returns a fully decrypted `SmtpSettingsInput` (password in plain
    text, in memory only) for the real SMTP connection - used by the
    settings screen's 'Test connection' button and by
    api/routes_notifications.py's send path, never persisted or logged."""
    from culprit.models.settings import SmtpSettingsInput
    from culprit.security.crypto import decrypt

    record = session.get(SettingsRecord, "smtp")
    if record is None:
        return SmtpSettingsInput()
    d = record.data_json
    return SmtpSettingsInput(
        host=d.get("host", ""),
        port=d.get("port", 587),
        username=d.get("username", ""),
        password=decrypt(d["password_ciphertext"]) if d.get("password_ciphertext") else "",
        encryption=d.get("encryption", "starttls"),
        from_address=d.get("from_address", ""),
        from_name=d.get("from_name", "Culprit"),
        default_recipients=d.get("default_recipients", []),
    )


def smtp_settings_view(session: Session):
    from culprit.models.settings import SmtpSettingsView

    record = session.get(SettingsRecord, "smtp")
    if record is None:
        return SmtpSettingsView()
    d = record.data_json
    return SmtpSettingsView(
        host=d.get("host", ""),
        port=d.get("port", 587),
        username=d.get("username", ""),
        password_configured=bool(d.get("password_ciphertext")),
        encryption=d.get("encryption", "starttls"),
        from_address=d.get("from_address", ""),
        from_name=d.get("from_name", "Culprit"),
        default_recipients=d.get("default_recipients", []),
        # A host is the one thing every send genuinely needs - username/
        # password can legitimately be blank (an open relay), same
        # "the field that's always required is what decides `configured`"
        # reasoning as Azure's subscription_ids.
        configured=bool(d.get("host")),
        last_tested_at=record.last_tested_at,
        last_test_ok=record.last_test_ok,
        last_test_message=record.last_test_message,
    )


# ── Email OAuth (Microsoft 365) settings ───────────────────────────────────
# Sibling to the SMTP settings above (provider="email_oauth"), never a
# replacement - routes_notifications.py picks between the two based on
# load_email_method() below. Same blank-password-preserves-existing rule
# as save_smtp_settings/save_azure_settings.

def save_email_oauth_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.EmailOAuthSettingsInput."""
    from culprit.security.crypto import encrypt

    record = session.get(SettingsRecord, "email_oauth")
    existing_password_ciphertext = record.data_json.get("password_ciphertext", "") if record else ""

    password_ciphertext = encrypt(cfg.password) if cfg.password else existing_password_ciphertext

    data = {
        "tenant_id": cfg.tenant_id,
        "client_id": cfg.client_id,
        "username": cfg.username,
        "password_ciphertext": password_ciphertext,
        "from_name": cfg.from_name,
        "default_recipients": cfg.default_recipients,
    }
    if record is None:
        record = SettingsRecord(provider="email_oauth", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def load_email_oauth_settings(session: Session):
    """Returns a fully decrypted `EmailOAuthSettingsInput` (password in
    plain text, in memory only) - used by the settings screen's 'Test
    connection' button and by api/routes_notifications.py's send path
    when the OAuth method is active, never persisted or logged."""
    from culprit.models.settings import EmailOAuthSettingsInput
    from culprit.security.crypto import decrypt

    record = session.get(SettingsRecord, "email_oauth")
    if record is None:
        return EmailOAuthSettingsInput()
    d = record.data_json
    return EmailOAuthSettingsInput(
        tenant_id=d.get("tenant_id", ""),
        client_id=d.get("client_id", ""),
        username=d.get("username", ""),
        password=decrypt(d["password_ciphertext"]) if d.get("password_ciphertext") else "",
        from_name=d.get("from_name", "Culprit"),
        default_recipients=d.get("default_recipients", []),
    )


def email_oauth_settings_view(session: Session):
    from culprit.models.settings import EmailOAuthSettingsView

    record = session.get(SettingsRecord, "email_oauth")
    if record is None:
        return EmailOAuthSettingsView()
    d = record.data_json
    return EmailOAuthSettingsView(
        tenant_id=d.get("tenant_id", ""),
        client_id=d.get("client_id", ""),
        username=d.get("username", ""),
        password_configured=bool(d.get("password_ciphertext")),
        from_name=d.get("from_name", "Culprit"),
        default_recipients=d.get("default_recipients", []),
        # tenant_id/client_id/username are the three fields every real
        # ROPC token request needs - a still-blank password legitimately
        # means "mid-setup", same "the fields that are always required
        # decide configured" convention as Azure/SMTP above.
        configured=bool(d.get("tenant_id") and d.get("client_id") and d.get("username")),
        last_tested_at=record.last_tested_at,
        last_test_ok=record.last_test_ok,
        last_test_message=record.last_test_message,
    )


# ── Email tcx-mailer (IT's own internal utility) settings ─────────────────
# A second sibling to the SMTP settings above (provider="email_tcx_mailer"),
# never a replacement - same three-way pick as email_oauth above, via
# load_email_method() below. Same blank-password-preserves-existing rule.

def save_tcx_mailer_settings(session: Session, cfg) -> SettingsRecord:
    """`cfg` is a culprit.models.settings.TcxMailerSettingsInput."""
    from culprit.security.crypto import encrypt

    record = session.get(SettingsRecord, "email_tcx_mailer")
    existing_password_ciphertext = record.data_json.get("password_ciphertext", "") if record else ""

    password_ciphertext = encrypt(cfg.password) if cfg.password else existing_password_ciphertext

    data = {
        "tenant": cfg.tenant,
        "username": cfg.username,
        "password_ciphertext": password_ciphertext,
        "from_name": cfg.from_name,
        "token_url": cfg.token_url,
        "api_url": cfg.api_url,
        "from_app": cfg.from_app,
        "default_recipients": cfg.default_recipients,
    }
    if record is None:
        record = SettingsRecord(provider="email_tcx_mailer", data_json=data)
        session.add(record)
    else:
        record.data_json = data
    session.commit()
    return record


def load_tcx_mailer_settings(session: Session):
    """Returns a fully decrypted `TcxMailerSettingsInput` (password in plain
    text, in memory only) - used by the settings screen's 'Test connection'
    button and by the send path when the tcx_mailer method is active, never
    persisted or logged.

    `default_recipients` specifically is driven by the `MAIL_RECIPIENT_LIST`
    env var (culprit/config.py) whenever it's set - deliberately NOT the
    same "env var seeds only the very first read, DB wins forever after"
    convention load_azure_settings uses for subscription_ids. Found live
    2026-12-20: a deployment with no reachable Settings UI (the serverless
    Function App) needed the recipient list to be the thing an operator
    edits via a redeploy-friendly app setting on an ongoing basis, not a
    one-time bootstrap value a single PUT call then permanently shadows -
    tenant/username/password are unaffected and still come from the
    database exactly as before (that part of a one-time PUT still stands;
    only the recipient list itself no longer needs repeating)."""
    from culprit.config import settings as env_settings
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.security.crypto import decrypt

    record = session.get(SettingsRecord, "email_tcx_mailer")
    env_recipients = list(env_settings.mail_recipient_list)
    if record is None:
        return TcxMailerSettingsInput(default_recipients=env_recipients)
    d = record.data_json
    return TcxMailerSettingsInput(
        tenant=d.get("tenant", ""),
        username=d.get("username", ""),
        password=decrypt(d["password_ciphertext"]) if d.get("password_ciphertext") else "",
        from_name=d.get("from_name", "Culprit"),
        token_url=d.get("token_url", ""),
        api_url=d.get("api_url", ""),
        from_app=d.get("from_app", ""),
        default_recipients=env_recipients or d.get("default_recipients", []),
    )


def tcx_mailer_settings_view(session: Session):
    from culprit.models.settings import TcxMailerSettingsView

    record = session.get(SettingsRecord, "email_tcx_mailer")
    if record is None:
        return TcxMailerSettingsView()
    d = record.data_json
    return TcxMailerSettingsView(
        tenant=d.get("tenant", ""),
        username=d.get("username", ""),
        password_configured=bool(d.get("password_ciphertext")),
        from_name=d.get("from_name", "Culprit"),
        token_url=d.get("token_url", ""),
        api_url=d.get("api_url", ""),
        from_app=d.get("from_app", ""),
        default_recipients=d.get("default_recipients", []),
        # tenant/username are the two fields every real token request needs -
        # a still-blank password legitimately means "mid-setup", same
        # convention as email_oauth_settings_view above.
        configured=bool(d.get("tenant") and d.get("username")),
        last_tested_at=record.last_tested_at,
        last_test_ok=record.last_test_ok,
        last_test_message=record.last_test_message,
    )


# ── Active email delivery method ────────────────────────────────────────────
# A one-field row (provider="email_method") deciding which configured
# method (SMTP, Microsoft 365 OAuth, or IT's own tcx-mailer utility above)
# api/routes_notifications.py actually sends through. "tcx_mailer" is the
# fallback ONLY for a deployment that has never touched email settings at
# all (a genuinely fresh install - 2026-11-02); see load_email_method's own
# docstring for why a deployment that already configured SMTP/OAuth before
# this third method existed - explicitly or not - keeps getting "smtp".

def save_email_method(session: Session, method: str) -> None:
    record = session.get(SettingsRecord, "email_method")
    data = {"method": method}
    if record is None:
        session.add(SettingsRecord(provider="email_method", data_json=data))
    else:
        record.data_json = data
    session.commit()


def load_email_method(session: Session) -> str:
    record = session.get(SettingsRecord, "email_method")
    if record is not None:
        return record.data_json.get("method", "tcx_mailer")

    # No explicit choice has ever been saved. Found by review 2026-11-02,
    # reproduced directly: defaulting straight to "tcx_mailer" here broke
    # the ALREADY-WORKING manual "Send Report" button (409
    # email_tcx_mailer_not_configured) - and would have silently no-op'd
    # auto-send too - for any deployment that configured SMTP or Microsoft
    # 365 OAuth before this third method existed and simply never
    # separately visited the method radio. This app has no schema/data
    # migration mechanism at all (confirmed - only the lazy ALTER-TABLE
    # column-adder in db/engine.py, which is schema, not data), so the
    # fallback itself has to tell "a pre-existing deployment that predates
    # this feature" apart from "a genuinely brand-new install" - checking
    # whether either OLDER method already has real data is exactly that
    # check. Such a deployment keeps getting "smtp", the one and only
    # historical default regardless of which of the two old methods it
    # actually set up (true before this feature too) - only a deployment
    # where NEITHER old method was ever touched gets the new default.
    smtp_record = session.get(SettingsRecord, "smtp")
    oauth_record = session.get(SettingsRecord, "email_oauth")
    smtp_configured = bool(smtp_record and smtp_record.data_json.get("host"))
    oauth_configured = bool(
        oauth_record
        and oauth_record.data_json.get("tenant_id")
        and oauth_record.data_json.get("client_id")
        and oauth_record.data_json.get("username")
    )
    if smtp_configured or oauth_configured:
        return "smtp"
    return "tcx_mailer"


def save_email_log(
    session: Session, *, run_id: str, recipients: list[str], requested_by: str, sent_at, status, message: str,
):
    """One row per report-email send attempt - an append-only audit log,
    same reasoning as save_remediation_action (a run can legitimately be
    re-sent)."""
    record = EmailLogRecord(
        run_id=run_id, recipients_json=recipients, requested_by=requested_by,
        sent_at=sent_at, status=status.value if hasattr(status, "value") else status, message=message,
    )
    session.add(record)
    session.commit()
    return record


def list_email_log(session: Session, limit: int = 50) -> list:
    """Every report email ever sent, most recent first - the compact
    "Recent sends" list on the Settings screen's Email tab. Capped at
    `limit`, same "already small, never paginated" convention as
    list_remediation_actions."""
    from culprit.models.email import EmailLogEntry, EmailStatus

    records = session.execute(
        select(EmailLogRecord).order_by(EmailLogRecord.sent_at.desc()).limit(limit)
    ).scalars().all()
    return [
        EmailLogEntry(
            id=r.id, run_id=r.run_id, recipients=r.recipients_json, requested_by=r.requested_by,
            sent_at=r.sent_at, status=EmailStatus(r.status), message=r.message,
        )
        for r in records
    ]


# ── Patch Installation Report ─────────────────────────────────────────────────
# Azure Update Manager-style full-fleet view (models/installation_report.py) -
# one row per run (InstallationReportRecord), not one row per machine, same
# "blob of structured rows" shape as ClusterRecord.members_json.

def save_installation_report(session: Session, run_id: str, rows: list, excluded_count: int) -> InstallationReportRecord:
    """`rows` is a list of `models.installation_report.InstallationOutcomeRow`.
    A run is only ever built once (live and demo both call this exactly
    once, right after their own pipeline completes) - a plain upsert-by-
    run_id, not an append-only log like RemediationActionRecord (there's
    nothing here that's meaningfully "re-sent" the way a remediation
    attempt or an email is)."""
    from culprit.models.installation_report import InstallationStatus

    succeeded = sum(1 for r in rows if r.status == InstallationStatus.SUCCEEDED)
    failed = sum(1 for r in rows if r.status == InstallationStatus.FAILED)
    unresponsive = sum(1 for r in rows if r.status == InstallationStatus.UNRESPONSIVE_OR_SHUTDOWN)

    data = [r.model_dump(mode="json") for r in rows]
    record = session.get(InstallationReportRecord, run_id)
    if record is None:
        record = InstallationReportRecord(
            run_id=run_id, rows_json=data, succeeded_count=succeeded, failed_count=failed,
            unresponsive_count=unresponsive, excluded_count=excluded_count,
            total_count=len(rows) + excluded_count,
        )
        session.add(record)
    else:
        record.rows_json = data
        record.succeeded_count = succeeded
        record.failed_count = failed
        record.unresponsive_count = unresponsive
        record.excluded_count = excluded_count
        record.total_count = len(rows) + excluded_count
    session.commit()
    return record


def installation_report_exists(session: Session, run_id: str) -> bool:
    """Cheap existence check - whether `load_installation_report` would
    return something, without building the full report. Used by the
    Fleet Report page to decide whether to show its "View installation
    report" link at all (found in review: the link was unconditional,
    so a run from before this feature existed - or one where the
    best-effort build in live_run.py/trigger_demo_run silently failed -
    led to a raw JSON 404, not a styled page)."""
    return session.get(InstallationReportRecord, run_id) is not None


def load_installation_report(session: Session, run_id: str):
    from culprit.models.installation_report import InstallationOutcomeRow, InstallationReport

    run_record = session.get(RunRecord, run_id)
    if run_record is None:
        return None
    record = session.get(InstallationReportRecord, run_id)
    if record is None:
        return None

    return InstallationReport(
        run=_patch_run_from_record(run_record),
        rows=[InstallationOutcomeRow.model_validate(r) for r in record.rows_json],
        excluded_count=record.excluded_count,
    )
