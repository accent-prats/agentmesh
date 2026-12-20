"""Settings for the Postgres-free serverless deployment, read ONLY from
environment variables (Function App app settings) - management's
2026-12-20 ask was explicit: no Settings UI, no DB-backed config at all
for this deployment, everything supplied as env vars.

Returns the SAME Pydantic models `culprit/db/repository.py`'s
load_*_settings functions return (AzureSettingsInput, DatadogSettingsInput,
TcxMailerSettingsInput, ScheduleSettingsInput, DisplayTimezoneSettingsInput)
so every downstream consumer (the collectors, build_credential,
send_tcx_mailer, the report templates) needs zero changes - only where the
settings come from changes, not their shape."""
from __future__ import annotations


def load_azure_settings():
    from culprit.config import settings
    from culprit.models.settings import AzureSettingsInput

    return AzureSettingsInput(
        subscription_ids=list(settings.subscription_ids),
        log_analytics_workspace_id=settings.log_analytics_workspace_id,
        tenant_id=settings.azure_tenant_id,
        client_id=settings.azure_client_id,
        client_secret=settings.azure_client_secret,
    )


def load_datadog_settings():
    from culprit.config import settings
    from culprit.models.settings import DatadogSettingsInput

    return DatadogSettingsInput(
        site=settings.datadog_site,
        api_key=settings.datadog_api_key,
        app_key=settings.datadog_app_key,
        personal_access_token=settings.datadog_personal_access_token,
    )


def load_tcx_mailer_settings():
    from culprit.config import settings
    from culprit.models.settings import TcxMailerSettingsInput

    return TcxMailerSettingsInput(
        tenant=settings.tcx_mailer_tenant,
        username=settings.tcx_mailer_username,
        password=settings.tcx_mailer_password,
        from_name=settings.tcx_mailer_from_name,
        token_url=settings.tcx_mailer_token_url,
        api_url=settings.tcx_mailer_api_url,
        from_app=settings.tcx_mailer_from_app,
        default_recipients=list(settings.mail_recipient_list),
    )


def load_schedule_settings():
    from culprit.config import settings
    from culprit.models.settings import ScheduleSettingsInput

    return ScheduleSettingsInput(
        enabled=settings.scheduler_enabled,
        cron_expression=settings.scheduled_cron,
        window_hours=settings.scheduled_window_hours,
        scope_name=settings.scheduled_scope_name,
    )


def load_display_timezone_settings():
    from culprit.config import settings
    from culprit.models.settings import DisplayTimezoneSettingsInput

    return DisplayTimezoneSettingsInput(timezone=settings.display_timezone)


def build_live_collectors_env():
    """The serverless, session-free equivalent of
    `culprit/api/deps.py::build_live_collectors(session)` - same collector
    wiring, settings sourced from env vars instead of a DB session."""
    from culprit.collectors.azure_auth import build_credential
    from culprit.collectors.azure_control_plane import AzureControlPlaneCollector
    from culprit.collectors.azure_monitor import AzureMonitorCollector
    from culprit.collectors.datadog_auth import datadog_is_configured
    from culprit.collectors.datadog_collector import DatadogCollector
    from culprit.collectors.guest_linux import GuestLinuxCollector
    from culprit.collectors.guest_windows import GuestWindowsCollector
    from culprit.models.evidence import Source

    azure_cfg = load_azure_settings()
    datadog_cfg = load_datadog_settings()
    credential = build_credential(azure_cfg)

    collectors = {
        Source.AZURE_CONTROL_PLANE: AzureControlPlaneCollector(credential=credential),
        Source.GUEST_LINUX: GuestLinuxCollector(credential=credential),
        Source.GUEST_WINDOWS: GuestWindowsCollector(credential=credential),
    }
    if datadog_is_configured(datadog_cfg):
        collectors[Source.DATADOG_METRIC] = DatadogCollector(settings=datadog_cfg)
    if azure_cfg.log_analytics_workspace_id:
        collectors[Source.AZURE_MONITOR] = AzureMonitorCollector(
            azure_cfg.log_analytics_workspace_id, credential=credential
        )
    return collectors, azure_cfg, credential
