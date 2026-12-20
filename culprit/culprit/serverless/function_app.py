"""Entry point for the Culprit Durable Functions app - registers the
orchestrator/activity Blueprints (`orchestrators.py`, `activities.py`)
and defines every trigger binding, one per existing TriggerMode:

- `scheduled_cycle_timer` (Timer) - the primary deliverable per
  management's "mostly scheduled, unattended" requirement: fires on
  `CULPRIT_SCHEDULE_CRON`, reads `scope_name`/`window_hours`/whether it's
  even enabled from env vars at fire time (branch `serverless-without-db`
  - see `blob_settings.py::load_schedule_settings`), unlike the Docker
  deployment's `scheduler/cron.py::scheduled_cycle`, which reads a
  live-editable DB row. Here, changing any of those needs an app-setting
  update (+ a Function App restart, not a full redeploy) - see this
  package's README for why that's a real, if small, behavior difference.
- `pre_flight_timer` (Timer, hourly) - calls `activities.run_pre_flight_scan`
  directly, no orchestration - kept deliberately simple per the
  proposal's own scope decision.
- `trigger_live_run_http` (HTTP) - the ad hoc / chat trigger's
  replacement; starts an orchestration and returns Durable Functions'
  standard check-status response so a caller can poll completion.
- `event_grid_trigger` (Event Grid) - the event-driven trigger's
  replacement. Azure Functions' native Event Grid binding handles the
  subscription-validation handshake itself, so - unlike today's manual
  webhook receiver (`scheduler/events.py`) - there is no handshake code
  to write here at all.

**branch serverless-without-db (2026-12-20)**: this deployment no longer
has a database at all (management's ask: remove Postgres, store run/job
artifacts in blob storage, "all config should be coming/supplied as
function app env variables" - see `culprit/serverless/blob_settings.py`).
The `get_azure_settings_http`/`put_azure_settings_http`/
`get_tcx_mailer_settings_http`/`put_tcx_mailer_settings_http` routes a
prior iteration of this branch added as a stand-in for the Settings
screen (there being no way to reach a DB-backed settings row otherwise)
are REMOVED here, not just unused - there is no settings row to read or
write any more. Configure this deployment entirely through Function App
app settings instead (`CULPRIT_SUBSCRIPTION_IDS`, `CULPRIT_TCX_MAILER_*`,
`MAIL_RECIPIENT_LIST`, etc. - see config.py for the full list every
`blob_settings.py` loader reads).
"""
from __future__ import annotations

import logging

import azure.durable_functions as df
import azure.functions as func

from culprit.serverless import activities, orchestrators

log = logging.getLogger(__name__)

app = df.DFApp(http_auth_level=func.AuthLevel.FUNCTION)
app.register_functions(activities.bp)
app.register_functions(orchestrators.bp)


@app.timer_trigger(schedule="%CULPRIT_SCHEDULE_CRON%", arg_name="timer", run_on_startup=False, use_monitor=True)
@app.durable_client_input(client_name="client")
async def scheduled_cycle_timer(timer: func.TimerRequest, client) -> None:
    from culprit.serverless import blob_settings

    cfg = blob_settings.load_schedule_settings()

    if not cfg.enabled:
        log.info("Scheduled cycle fired but CULPRIT_SCHEDULER_ENABLED is not true - skipping")
        return

    instance_id = await client.start_new(
        "pipeline_orchestrator",
        client_input={
            "scope_name": cfg.scope_name,
            "window_hours": cfg.window_hours,
            "trigger_mode": "scheduled",
            "maintenance_configuration_id": "Not tied to a maintenance schedule",
        },
    )
    log.info("Scheduled cycle started orchestration %s (scope=%s)", instance_id, cfg.scope_name)


@app.timer_trigger(schedule="0 0 * * * *", arg_name="timer", run_on_startup=False, use_monitor=True)
def pre_flight_timer(timer: func.TimerRequest) -> None:
    result = activities.run_pre_flight_scan({})
    log.info("Pre-flight scan: %s", result)


@app.route(route="runs/live", methods=["POST"])
@app.durable_client_input(client_name="client")
async def trigger_live_run_http(req: func.HttpRequest, client) -> func.HttpResponse:
    try:
        body = req.get_json()
    except ValueError:
        body = {}

    instance_id = await client.start_new(
        "pipeline_orchestrator",
        client_input={
            "scope_name": body.get("scope_name", "ad-hoc"),
            "window_hours": body.get("window_hours", 24),
            "trigger_mode": "ad_hoc",
            "maintenance_configuration_id": body.get("maintenance_configuration_id", "Not tied to a maintenance schedule"),
        },
    )
    log.info("Ad hoc trigger started orchestration %s", instance_id)
    return client.create_check_status_response(req, instance_id)


@app.event_grid_trigger(arg_name="event")
@app.durable_client_input(client_name="client")
async def event_grid_trigger(event: func.EventGridEvent, client) -> None:
    data = event.get_json()
    run_ref = data.get("run_id") or data.get("correlationId") or event.id

    instance_id = await client.start_new(
        "pipeline_orchestrator",
        client_input={
            "scope_name": str(run_ref),
            "window_hours": 24,
            "trigger_mode": "event_driven",
            "maintenance_configuration_id": "Not tied to a maintenance schedule",
        },
    )
    log.info("Event-driven trigger (ref=%s) started orchestration %s", run_ref, instance_id)
