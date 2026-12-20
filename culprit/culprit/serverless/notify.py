"""The Postgres-free serverless deployment's auto-email step - the
session/DB-coupled equivalent of `culprit/notifications/auto_report_email.py
::send_report_on_completion`, rebuilt against `blob_repository`/
`blob_settings` instead of a SQLAlchemy session. Deliberately a parallel
module, not a shared abstraction bolted onto the original (same reasoning
as blob_repository.py's own docstring) - the original stays exactly as-is
for the Docker/Compose deployment.

Also uploads the same report.zip this already builds to blob storage at a
predictable path (`runs/{run_id}/report.zip`), per management's ask to
"maintain run/job specific artifacts (including the zip) in blob
storage" - see `report_zip_sas_url` below for how the "unique link" part
is served.

**Deliberate design note, flagged for review**: the generated SAS link is
NOT embedded in the notification email body. The email's HTML template
(reporting/render.py::render_email_report_html) was deliberately changed
2026-11-02 to contain zero links of any kind, specifically to avoid
corporate phishing scanners flagging/quarantining it (see that function's
own docstring) - the zip is instead attached directly to the email
exactly as before. The blob copy + SAS link exist for retention/audit
access (e.g. pulling a specific run's report after the fact), not as a
recipient-facing clickable link. If a clickable link in the email is
actually wanted despite that tradeoff, say so explicitly - this is an
intentional, reviewable judgment call, not an oversight.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from culprit.models.patch_run import TriggerMode
from culprit.models.report import FleetReport
from culprit.serverless import blob_repository, blob_settings, blob_store

log = logging.getLogger(__name__)

_REPORT_ZIP_PATH_TEMPLATE = "runs/{run_id}/report.zip"


def build_offline_report_bundle_env(report: FleetReport) -> bytes:
    """Session-free equivalent of reporting/report_bundle.py::
    build_offline_report_bundle - same single-file HTML-in-a-zip shape,
    installation report + display timezone sourced from blob_repository/
    blob_settings instead of a DB session."""
    import io
    import zipfile

    from culprit.reporting.render import render_offline_report_email_html

    run_id = report.run.run_id
    tz_name = blob_settings.load_display_timezone_settings().timezone

    installation_report = None
    if blob_repository.installation_report_exists(run_id):
        installation_report = blob_repository.load_installation_report(run_id)

    html = render_offline_report_email_html(report, installation_report, tz_name=tz_name)

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.html", html.encode("utf-8"))
    return buffer.getvalue()


def _build_subject_and_body(report: FleetReport, tz_name: str) -> tuple[str, str]:
    """Same template/subject as auto_report_email.py's own
    `_build_subject_and_body` - duplicated rather than imported because
    the original is a private (`_`-prefixed) helper of a module this one
    deliberately doesn't depend on; both call the same underlying
    `render_email_report_html`."""
    from culprit.reporting.notify import top_entries
    from culprit.reporting.render import render_email_report_html

    zone = ZoneInfo(tz_name)
    run = report.run
    when = run.ended_at or run.started_at or datetime.now(timezone.utc)
    when_local = (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).astimezone(zone)
    date_str = when_local.strftime("%Y-%m-%d")

    subject = (
        f"PatchInsight Patch RCA — {run.scope_name} — {date_str} — "
        f"{report.total_failed}/{report.total_machines} failed"
    )
    html_body = render_email_report_html(
        report, top_entries=top_entries(report), note="",
        requested_by="system (auto-send on completion)", tz_name=tz_name,
    )
    return subject, html_body


def upload_report_zip(run_id: str, report_bundle_bytes: bytes) -> str:
    """Uploads the already-built report bundle to blob storage at a
    predictable path and returns a time-limited SAS URL to it (see this
    module's own docstring for why that URL isn't put in the email body)."""
    from culprit.config import settings

    path = _REPORT_ZIP_PATH_TEMPLATE.format(run_id=run_id)
    blob_store.put_bytes(settings.blob_runs_container, path, report_bundle_bytes, content_type="application/zip")
    return blob_store.generate_sas_url(settings.blob_runs_container, path)


def report_zip_sas_url(run_id: str, *, expiry_days: int | None = None) -> str:
    """Mints a fresh SAS URL for an already-uploaded run's report.zip -
    for whoever needs to retrieve it after the fact (ops/audit), without
    needing the original upload call's return value."""
    from culprit.config import settings

    return blob_store.generate_sas_url(
        settings.blob_runs_container, _REPORT_ZIP_PATH_TEMPLATE.format(run_id=run_id), expiry_days=expiry_days
    )


def send_report_on_completion_env(report: FleetReport, trigger_mode: TriggerMode) -> None:
    """Best-effort - never raises. Session-free equivalent of
    auto_report_email.py::send_report_on_completion: resolves the
    tcx-mailer config from env vars (the only method this serverless
    deployment supports - see blob_settings.load_tcx_mailer_settings),
    skips quietly if no recipients are configured, otherwise builds the
    offline bundle, sends it, and uploads the same bytes to blob
    storage."""
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    run_id = report.run.run_id
    try:
        cfg = blob_settings.load_tcx_mailer_settings()
        recipients = cfg.default_recipients
        if not recipients:
            log.info(
                "notify: no default recipients configured (MAIL_RECIPIENT_LIST) - skipping auto-send for run %s",
                run_id,
            )
            return

        tz_name = blob_settings.load_display_timezone_settings().timezone
        subject, html_body = _build_subject_and_body(report, tz_name)
        report_bundle_bytes = build_offline_report_bundle_env(report)

        from culprit.reporting.report_bundle import offline_report_attachment_filename

        attachments = [(offline_report_attachment_filename(report, tz_name), report_bundle_bytes)]

        ok, message = send_tcx_mailer(cfg, recipients, subject, html_body, attachments)

        try:
            sas_url = upload_report_zip(run_id, report_bundle_bytes)
            log.info("notify: uploaded report.zip for run %s to blob storage (%s)", run_id, sas_url)
        except Exception:  # noqa: BLE001 - the email send already succeeded/failed independently; don't let the blob upload sink that outcome
            log.exception("notify: failed to upload report.zip to blob storage for run %s", run_id)

        if ok:
            log.info("notify: sent report for run %s via tcx_mailer to %d recipient(s)", run_id, len(recipients))
        else:
            log.warning("notify: failed to send report for run %s via tcx_mailer: %s", run_id, message)
    except Exception:  # noqa: BLE001 - must not fail a run that already completed successfully
        log.exception("notify: failed to auto-send the report email for run %s", run_id)
