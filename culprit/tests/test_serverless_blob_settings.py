"""culprit/serverless/blob_settings.py - the Postgres-free serverless
deployment's env-var-only settings loaders. Verifies each loader reads
the right config.py field into the right Pydantic model field - the
exact mapping a real production run depends on, not just "it returns
something"."""
from __future__ import annotations

import dataclasses

import culprit.config as config_module
from culprit.serverless import blob_settings


def _with_settings(monkeypatch, **overrides):
    monkeypatch.setattr(config_module, "settings", dataclasses.replace(config_module.settings, **overrides))


def test_load_azure_settings_reads_subscription_ids_and_workspace_from_env(monkeypatch):
    _with_settings(
        monkeypatch,
        subscription_ids=("sub-1", "sub-2"),
        log_analytics_workspace_id="workspace-1",
        azure_tenant_id="tenant-1",
        azure_client_id="client-1",
        azure_client_secret="secret-1",
    )

    cfg = blob_settings.load_azure_settings()

    assert cfg.subscription_ids == ["sub-1", "sub-2"]
    assert cfg.log_analytics_workspace_id == "workspace-1"
    assert cfg.tenant_id == "tenant-1"
    assert cfg.client_id == "client-1"
    assert cfg.client_secret == "secret-1"


def test_load_azure_settings_defaults_to_empty_when_nothing_is_set(monkeypatch):
    _with_settings(monkeypatch, subscription_ids=(), log_analytics_workspace_id="")

    cfg = blob_settings.load_azure_settings()

    assert cfg.subscription_ids == []
    assert cfg.log_analytics_workspace_id == ""


def test_load_datadog_settings_reads_every_field_from_env(monkeypatch):
    _with_settings(
        monkeypatch,
        datadog_site="datadoghq.eu",
        datadog_api_key="api-key-1",
        datadog_app_key="app-key-1",
        datadog_personal_access_token="pat-1",
    )

    cfg = blob_settings.load_datadog_settings()

    assert cfg.site == "datadoghq.eu"
    assert cfg.api_key == "api-key-1"
    assert cfg.app_key == "app-key-1"
    assert cfg.personal_access_token == "pat-1"


def test_load_tcx_mailer_settings_reads_every_field_from_env(monkeypatch):
    _with_settings(
        monkeypatch,
        tcx_mailer_tenant="arcserve",
        tcx_mailer_username="patchinsight-svc",
        tcx_mailer_password="real-secret",
        tcx_mailer_from_name="PatchInsight Prod",
        tcx_mailer_token_url="https://token.example/oauth",
        tcx_mailer_api_url="https://api.example/notify",
        tcx_mailer_from_app="patchinsight",
        mail_recipient_list=("oncall@arcserve.com", "alerts@arcserve.com"),
    )

    cfg = blob_settings.load_tcx_mailer_settings()

    assert cfg.tenant == "arcserve"
    assert cfg.username == "patchinsight-svc"
    assert cfg.password == "real-secret"
    assert cfg.from_name == "PatchInsight Prod"
    assert cfg.token_url == "https://token.example/oauth"
    assert cfg.api_url == "https://api.example/notify"
    assert cfg.from_app == "patchinsight"
    assert cfg.default_recipients == ["oncall@arcserve.com", "alerts@arcserve.com"]


def test_load_schedule_settings_reads_every_field_from_env(monkeypatch):
    _with_settings(
        monkeypatch,
        scheduler_enabled=True,
        scheduled_cron="0 6 * * *",
        scheduled_window_hours=48,
        scheduled_scope_name="nightly",
    )

    cfg = blob_settings.load_schedule_settings()

    assert cfg.enabled is True
    assert cfg.cron_expression == "0 6 * * *"
    assert cfg.window_hours == 48
    assert cfg.scope_name == "nightly"


def test_load_display_timezone_settings_reads_from_env(monkeypatch):
    _with_settings(monkeypatch, display_timezone="America/New_York")

    cfg = blob_settings.load_display_timezone_settings()

    assert cfg.timezone == "America/New_York"


def test_build_live_collectors_env_wires_azure_and_skips_unconfigured_datadog(monkeypatch):
    from culprit.models.evidence import Source

    _with_settings(
        monkeypatch,
        subscription_ids=("sub-1",),
        log_analytics_workspace_id="",
        datadog_api_key="",
        datadog_app_key="",
        datadog_personal_access_token="",
    )
    monkeypatch.setattr(
        "culprit.collectors.azure_auth.build_credential", lambda cfg: "fake-credential"
    )

    collectors, azure_cfg, credential = blob_settings.build_live_collectors_env()

    assert credential == "fake-credential"
    assert azure_cfg.subscription_ids == ["sub-1"]
    assert Source.AZURE_CONTROL_PLANE in collectors
    assert Source.GUEST_LINUX in collectors
    assert Source.GUEST_WINDOWS in collectors
    # Datadog wasn't configured (every credential field blank) - must not
    # be registered at all, same contract as api/deps.py::build_live_collectors.
    assert Source.DATADOG_METRIC not in collectors
    # No log analytics workspace configured either.
    assert Source.AZURE_MONITOR not in collectors


def test_build_live_collectors_env_registers_datadog_when_configured(monkeypatch):
    from culprit.models.evidence import Source

    _with_settings(
        monkeypatch,
        subscription_ids=("sub-1",),
        log_analytics_workspace_id="workspace-1",
        datadog_api_key="api-key-1",
        datadog_app_key="app-key-1",
        datadog_personal_access_token="",
    )
    monkeypatch.setattr(
        "culprit.collectors.azure_auth.build_credential", lambda cfg: "fake-credential"
    )

    collectors, _azure_cfg, _credential = blob_settings.build_live_collectors_env()

    assert Source.DATADOG_METRIC in collectors
    assert Source.AZURE_MONITOR in collectors
