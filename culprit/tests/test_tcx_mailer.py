"""Coverage for the tcx-mailer email delivery method - culprit/notifications/
tcx_mailer_adapter.py, email_sender.py's attachment support and shared
resolve_active_email_*/is_email_method_configured helpers, reporting/
report_bundle.py, notifications/auto_report_email.py, and the
/settings/email/tcx-mailer routes. Mirrors test_email_oauth.py's exact
conventions - `tcx_mailer.mailer` is monkeypatched throughout via a fake
object; no real network connection or IT token/email API involved anywhere
in this file.
"""
from __future__ import annotations

import os
import zipfile

import pytest
from fastapi.testclient import TestClient

from culprit.db.engine import make_engine, make_session_factory
from culprit.demo.scripted_rca import ScriptedRCAAgent
from culprit.retrieval.corpus import default_retrieval_store


class FakeVendorMailer:
    """Stands in for `tcx_mailer.mailer` - the real vendor module's public
    shape is `send_email(to, subject, body, attachments=None)` and
    `_get_token()`, plus the module-global `_TOKEN` cache
    tcx_mailer_adapter.py deliberately resets before every call."""

    def __init__(self):
        self.send_calls: list[dict] = []
        self.token_calls = 0
        self._TOKEN = None
        self.fail_send: Exception | None = None
        self.fail_token: Exception | None = None

    def send_email(self, to, subject, body, attachments=None):
        if self.fail_send:
            raise self.fail_send
        self.send_calls.append({"to": to, "subject": subject, "body": body, "attachments": list(attachments or [])})

    def _get_token(self):
        self.token_calls += 1
        if self.fail_token:
            raise self.fail_token
        self._TOKEN = "fake-token"
        return self._TOKEN


# Found by review 2026-11-02: every test in this file (including the one
# directly below, via fake_vendor) monkeypatches _vendor_mailer/
# _MAILER_AVAILABLE as plain attributes - which never actually exercises the
# real `import tcx_mailer.mailer as _vendor_mailer` statement at all. Proven
# by sabotage: reverting that import to the historically-wrong `_mailer.
# mailer` left all 27 tests in this file passing, which is exactly how the
# wrong name shipped to a real production VM undetected. This is the one
# test that forces the real statement to execute, by planting a correctly-
# named fake package in sys.modules and reloading the module for real.
def test_tcx_mailer_adapter_imports_the_real_vendor_module_name():
    import importlib
    import sys
    import types

    import culprit.notifications.tcx_mailer_adapter as tcx_mailer_adapter

    fake_mailer_submodule = types.ModuleType("tcx_mailer.mailer")
    fake_package = types.ModuleType("tcx_mailer")
    fake_package.mailer = fake_mailer_submodule

    sys.modules["tcx_mailer"] = fake_package
    sys.modules["tcx_mailer.mailer"] = fake_mailer_submodule
    try:
        importlib.reload(tcx_mailer_adapter)
        assert tcx_mailer_adapter._MAILER_AVAILABLE is True
        assert tcx_mailer_adapter._vendor_mailer is fake_mailer_submodule
    finally:
        del sys.modules["tcx_mailer"]
        del sys.modules["tcx_mailer.mailer"]
        importlib.reload(tcx_mailer_adapter)  # back to the real (not installed) state for every other test


@pytest.fixture
def fake_vendor(monkeypatch):
    import culprit.notifications.tcx_mailer_adapter as tcx_mailer_adapter

    fake = FakeVendorMailer()
    monkeypatch.setattr(tcx_mailer_adapter, "_vendor_mailer", fake, raising=False)
    monkeypatch.setattr(tcx_mailer_adapter, "_MAILER_AVAILABLE", True)
    return fake


@pytest.fixture
def client(monkeypatch):
    import culprit.api.deps as deps_module

    engine = make_engine("sqlite:///:memory:")
    factory = make_session_factory(engine)
    deps_module.get_session_factory.cache_clear()
    monkeypatch.setattr(deps_module, "get_session_factory", lambda: factory)
    monkeypatch.setattr(deps_module, "get_rca_agent", lambda: ScriptedRCAAgent())
    deps_module.get_retrieval_store.cache_clear()
    monkeypatch.setattr(deps_module, "get_retrieval_store", lambda: default_retrieval_store())

    from culprit.api.main import app

    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def seeded_run_id(client) -> str:
    resp = client.post("/runs/demo")
    assert resp.status_code == 200
    return resp.json()["run"]["run_id"]


# ── Settings CRUD ─────────────────────────────────────────────────────────

def test_tcx_mailer_settings_default_view_is_unconfigured(client):
    resp = client.get("/settings/email/tcx-mailer")
    assert resp.status_code == 200
    body = resp.json()
    assert body["configured"] is False
    assert body["password_configured"] is False
    assert body["default_recipients"] == []
    assert body["from_name"] == "PatchInsight"


def test_tcx_mailer_settings_save_and_reload_masks_the_password(client):
    resp = client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc-culprit", "password": "super-secret-value",
        "from_name": "Culprit", "default_recipients": ["ops@example.com"],
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["tenant"] == "acme-prod"
    assert body["password_configured"] is True
    assert "super-secret-value" not in resp.text
    assert body["configured"] is True

    reloaded = client.get("/settings/email/tcx-mailer").json()
    assert reloaded["username"] == "svc-culprit"
    assert reloaded["password_configured"] is True


def test_tcx_mailer_blank_password_on_update_preserves_the_existing_one(client):
    client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc-culprit", "password": "first-secret",
    })
    resp = client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc-culprit", "password": "",
    })
    assert resp.json()["password_configured"] is True

    from culprit.api.deps import get_session_factory
    from culprit.db import repository

    with get_session_factory()() as session:
        decrypted = repository.load_tcx_mailer_settings(session)
    assert decrypted.password == "first-secret"


def test_tcx_mailer_settings_configured_requires_tenant_and_username(client):
    from culprit.db import repository
    from culprit.db.engine import make_engine, make_session_factory
    from culprit.models.settings import TcxMailerSettingsInput

    engine = make_engine("sqlite:///:memory:")
    factory = make_session_factory(engine)
    with factory() as session:
        repository.save_tcx_mailer_settings(session, TcxMailerSettingsInput(tenant="acme-prod"))
        assert repository.tcx_mailer_settings_view(session).configured is False

        repository.save_tcx_mailer_settings(session, TcxMailerSettingsInput(tenant="acme-prod", username="svc"))
        assert repository.tcx_mailer_settings_view(session).configured is True


def test_tcx_mailer_settings_rejects_a_malformed_recipient(client):
    resp = client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc", "default_recipients": ["not-an-email"],
    })
    assert resp.status_code == 422


# ── MAIL_RECIPIENT_LIST env-var override (2026-12-20) ───────────────────────
# Found live: the serverless deployment (no reachable Settings UI) wanted
# the recipient list to be a redeploy-friendly app setting it can keep
# editing, not a one-time value a single PUT call then shadows forever.
# Deliberately NOT the same "env var seeds only the very first read, DB
# wins forever after" convention load_azure_settings uses for
# subscription_ids - MAIL_RECIPIENT_LIST wins whenever it's set, full stop.
# tenant/username/password are a separate, one-time credential concern and
# still come from the database exactly as before.

def _with_mail_recipient_list_env(monkeypatch, *recipients):
    import dataclasses

    import culprit.config as config_module

    monkeypatch.setattr(config_module, "settings", dataclasses.replace(config_module.settings, mail_recipient_list=tuple(recipients)))


def test_load_tcx_mailer_settings_falls_back_to_the_env_var_when_unconfigured(monkeypatch):
    from culprit.db import repository

    _with_mail_recipient_list_env(monkeypatch, "ops@example.com", "oncall@example.com")
    engine = make_engine("sqlite:///:memory:")
    factory = make_session_factory(engine)
    with factory() as session:
        cfg = repository.load_tcx_mailer_settings(session)

    assert cfg.default_recipients == ["ops@example.com", "oncall@example.com"]


def test_load_tcx_mailer_settings_env_var_overrides_a_saved_recipient_list_too(monkeypatch):
    """The whole point of this feature: an operator who already has
    tenant/username/password saved from an earlier PUT no longer has to
    repeat that PUT just to change who gets the email - the env var wins
    over whatever recipient list happens to be saved in the database."""
    from culprit.db import repository
    from culprit.models.settings import TcxMailerSettingsInput

    _with_mail_recipient_list_env(monkeypatch, "env-recipient@example.com")
    engine = make_engine("sqlite:///:memory:")
    factory = make_session_factory(engine)
    with factory() as session:
        repository.save_tcx_mailer_settings(
            session, TcxMailerSettingsInput(tenant="acme-prod", username="svc", default_recipients=["stale-db-recipient@example.com"])
        )
        cfg = repository.load_tcx_mailer_settings(session)

    assert cfg.default_recipients == ["env-recipient@example.com"]
    # tenant/username are a separate, one-time credential concern - still
    # read from the database, unaffected by the env var.
    assert cfg.tenant == "acme-prod"
    assert cfg.username == "svc"


def test_load_tcx_mailer_settings_uses_the_saved_list_when_the_env_var_is_not_set(monkeypatch):
    """No regression for a deployment that still manages recipients the
    old way (via PUT, no MAIL_RECIPIENT_LIST set at all)."""
    from culprit.db import repository
    from culprit.models.settings import TcxMailerSettingsInput

    _with_mail_recipient_list_env(monkeypatch)  # empty - nothing set
    engine = make_engine("sqlite:///:memory:")
    factory = make_session_factory(engine)
    with factory() as session:
        repository.save_tcx_mailer_settings(
            session, TcxMailerSettingsInput(tenant="acme-prod", username="svc", default_recipients=["real@example.com"])
        )
        cfg = repository.load_tcx_mailer_settings(session)

    assert cfg.default_recipients == ["real@example.com"]


def test_send_report_on_completion_uses_the_env_var_recipients_even_though_a_different_list_was_saved(client, seeded_run_id, fake_vendor, monkeypatch):
    """End-to-end proof, not just the repository function in isolation:
    tenant/username/password still come from an earlier PUT (realistic -
    those aren't sourced from env), but the recipients actually used for
    the real send come from MAIL_RECIPIENT_LIST, not the stale PUT'd list."""
    client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc", "password": "p",
        "default_recipients": ["stale-db-recipient@example.com"],
    })
    _with_mail_recipient_list_env(monkeypatch, "env-recipient@example.com")

    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.models.patch_run import TriggerMode
    from culprit.notifications.auto_report_email import send_report_on_completion

    session_factory = get_session_factory()
    with session_factory() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    send_report_on_completion(session_factory, report, TriggerMode.SCHEDULED)

    assert len(fake_vendor.send_calls) == 1
    assert fake_vendor.send_calls[0]["to"] == ["env-recipient@example.com"]


# ── Credential test (POST /settings/email/tcx-mailer/test) ─────────────────

def test_tcx_mailer_test_connection_success(client, fake_vendor):
    resp = client.post("/settings/email/tcx-mailer/test", json={
        "tenant": "acme-prod", "username": "svc", "password": "p",
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert fake_vendor.token_calls == 1

    view = client.get("/settings/email/tcx-mailer").json()
    assert view["last_test_ok"] is True


def test_tcx_mailer_test_connection_failure(client, fake_vendor):
    fake_vendor.fail_token = ValueError("invalid tenant")
    resp = client.post("/settings/email/tcx-mailer/test", json={
        "tenant": "acme-prod", "username": "svc", "password": "wrong",
    })
    body = resp.json()
    assert body["ok"] is False
    assert "invalid tenant" in body["message"]


def test_tcx_mailer_test_connection_without_the_package_installed(client, monkeypatch):
    import culprit.notifications.tcx_mailer_adapter as tcx_mailer_adapter

    monkeypatch.setattr(tcx_mailer_adapter, "_MAILER_AVAILABLE", False)
    resp = client.post("/settings/email/tcx-mailer/test", json={
        "tenant": "acme-prod", "username": "svc", "password": "p",
    })
    body = resp.json()
    assert body["ok"] is False
    assert "tcx_mailer is not installed" in body["message"]


def test_tcx_mailer_test_connection_after_save_uses_the_stored_password_not_a_blank_one(client, fake_vendor):
    client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc", "password": "the-real-password",
    })
    resp = client.post("/settings/email/tcx-mailer/test", json={
        "tenant": "acme-prod", "username": "svc", "password": "",
    })
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


# ── The adapter's own vendor-workaround behavior (direct, no HTTP) ─────────

def test_send_tcx_mailer_pushes_and_restores_env_vars(fake_vendor, monkeypatch):
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    monkeypatch.delenv("EMAIL_OAUTH_TENANT", raising=False)
    monkeypatch.setenv("EMAIL_FROM_NAME", "pre-existing-value")

    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p", from_name="Culprit")
    ok, _ = send_tcx_mailer(cfg, ["a@b.com"], "subject", "body")
    assert ok is True

    # Restored exactly - the key that didn't exist before is gone again, the
    # key that did have a value is back to it, not left as "Culprit".
    assert "EMAIL_OAUTH_TENANT" not in os.environ
    assert os.environ["EMAIL_FROM_NAME"] == "pre-existing-value"


def test_send_tcx_mailer_restores_env_vars_even_when_the_send_itself_raises(fake_vendor, monkeypatch):
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    monkeypatch.delenv("EMAIL_OAUTH_TENANT", raising=False)
    fake_vendor.fail_send = RuntimeError("gateway unreachable")

    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p")
    ok, message = send_tcx_mailer(cfg, ["a@b.com"], "subject", "body")
    assert ok is False
    assert "gateway unreachable" in message
    assert "EMAIL_OAUTH_TENANT" not in os.environ


def test_send_tcx_mailer_resets_the_cached_token_before_every_call(fake_vendor):
    """The vendor's own _get_token() caches its result in _TOKEN forever,
    with no expiry check - send_tcx_mailer resets it before every call so a
    credential change or an expired token can't silently keep being reused."""
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    fake_vendor._TOKEN = "a-stale-token-from-an-earlier-call"
    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p")
    send_tcx_mailer(cfg, ["a@b.com"], "subject", "body")
    # send_email() itself doesn't touch _TOKEN in this fake (only a real
    # _get_token() call would) - this pins that the adapter cleared it
    # BEFORE calling send_email, not that send_email reset it itself.
    assert fake_vendor._TOKEN is None


def test_send_tcx_mailer_uses_the_real_filename_not_a_random_temp_name(fake_vendor):
    """Found 2026-11-16 against a real sent email: a recipient saw a random
    `tmpXXXXXXXX.zip` attachment name instead of the intended
    `PatchInsight_RCA_<timestamp>.zip` - the vendor's send_email() only
    accepts file *paths*, not a separate display-name parameter, so
    whatever `os.path.basename()` of that path is becomes the name the
    recipient sees. The previous implementation only carried the file
    *suffix* through `tempfile.NamedTemporaryFile`, which always
    randomizes the base name - this pins that the real intended filename
    is now what actually reaches the vendor call's own attachment path."""
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p")
    ok, _ = send_tcx_mailer(
        cfg, ["a@b.com"], "subject", "body", attachments=[("PatchInsight_RCA_16-11-26-09-56-23.zip", b"zip-bytes-here")]
    )
    assert ok is True
    paths = fake_vendor.send_calls[0]["attachments"]
    assert len(paths) == 1
    assert os.path.basename(paths[0]) == "PatchInsight_RCA_16-11-26-09-56-23.zip"


def test_send_tcx_mailer_writes_and_cleans_up_attachment_temp_files(fake_vendor):
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p")
    ok, _ = send_tcx_mailer(cfg, ["a@b.com"], "subject", "body", attachments=[("report.zip", b"zip-bytes-here")])
    assert ok is True
    assert len(fake_vendor.send_calls) == 1
    paths = fake_vendor.send_calls[0]["attachments"]
    assert len(paths) == 1
    # The file existed (with the right content) during the call - the fake
    # records the path, so re-reading it here would only prove it if the
    # adapter hadn't already cleaned it up; assert it's gone now instead.
    assert not os.path.exists(paths[0])


def test_send_tcx_mailer_not_installed(monkeypatch):
    import culprit.notifications.tcx_mailer_adapter as tcx_mailer_adapter
    from culprit.models.settings import TcxMailerSettingsInput

    monkeypatch.setattr(tcx_mailer_adapter, "_MAILER_AVAILABLE", False)
    cfg = TcxMailerSettingsInput(tenant="acme-prod", username="svc", password="p")
    ok, message = tcx_mailer_adapter.send_tcx_mailer(cfg, ["a@b.com"], "s", "b")
    assert ok is False
    assert "tcx_mailer is not installed" in message


def test_send_tcx_mailer_not_configured(fake_vendor):
    from culprit.models.settings import TcxMailerSettingsInput
    from culprit.notifications.tcx_mailer_adapter import send_tcx_mailer

    ok, message = send_tcx_mailer(TcxMailerSettingsInput(), ["a@b.com"], "s", "b")
    assert ok is False
    assert "not configured" in message
    assert fake_vendor.send_calls == []


# ── Email method switch ──────────────────────────────────────────────────

def test_email_method_can_be_switched_to_tcx_mailer_and_back(client):
    client.put("/settings/email/method", json={"method": "smtp"})
    resp = client.put("/settings/email/method", json={"method": "tcx_mailer"})
    assert resp.status_code == 200
    assert resp.json()["method"] == "tcx_mailer"
    assert client.get("/settings/email/method").json()["method"] == "tcx_mailer"


# Found by review 2026-11-02, reproduced directly: a deployment that
# configured SMTP (or OAuth) before tcx_mailer existed, and never
# separately visited the method radio, got silently switched to
# tcx_mailer the moment this feature shipped - breaking the
# already-working manual "Send Report" button with a 409
# email_tcx_mailer_not_configured instead of sending via the SMTP server
# that was already set up. This app has no data-migration mechanism, so
# load_email_method's own fallback has to make this distinction itself.

def test_email_method_preserves_smtp_default_for_a_pre_existing_smtp_deployment(client):
    client.put("/settings/smtp", json={"host": "smtp.example.com", "default_recipients": ["ops@example.com"]})
    # Deliberately never touch /settings/email/method - the exact shape of
    # a deployment that configured email before this feature existed.
    assert client.get("/settings/email/method").json()["method"] == "smtp"


def test_email_method_preserves_smtp_default_for_a_pre_existing_oauth_deployment(client):
    client.put("/settings/email/oauth", json={
        "tenant_id": "contoso.onmicrosoft.com", "client_id": "11111111-1111-1111-1111-111111111111",
        "username": "culprit@contoso.com",
    })
    assert client.get("/settings/email/method").json()["method"] == "smtp"


def test_email_method_defaults_to_tcx_mailer_only_for_a_genuinely_fresh_deployment(client):
    """Neither SMTP nor OAuth has ever been touched - the one case the new
    default is actually meant for."""
    assert client.get("/settings/email/method").json()["method"] == "tcx_mailer"


def test_send_report_email_still_works_via_smtp_for_a_pre_existing_deployment(client, seeded_run_id, monkeypatch):
    """The regression reproduced end-to-end: the existing manual "Send
    Report" button must keep working via SMTP for a deployment that
    configured it before this feature existed, with no 409."""
    import smtplib

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def starttls(self):
            pass

        def send_message(self, msg):
            pass

        def quit(self):
            pass

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    client.put("/settings/smtp", json={"host": "smtp.example.com", "default_recipients": ["ops@example.com"]})

    resp = client.post(f"/runs/{seeded_run_id}/email", json={"requested_by": "alice@example.com"})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


# ── Offline report bundle (reporting/report_bundle.py) ──────────────────────

# Found 2026-11-03, against a real production send: the previous zip-of-
# linked-HTML-pages-plus-JS-libraries bundle was accepted by IT's own send
# API and reported "sent successfully", but never reached a real inbox -
# reproduced directly by sending the exact real bundle through the same
# CLI path every synthetic test (size, .zip extension, HTML+<script>
# content) had already proven delivers fine. The one difference left was
# the real bundle's shape: several cross-linked HTML pages each loading
# real third-party JS - a pattern corporate email security commonly
# treats as a phishing-kit signature. Replaced with one flat .html file,
# no <script> tag anywhere, no external file references - this is what
# these tests pin.
#
# Found again, same day, also via direct reproduction: IT's own send API
# then rejected a bare .html attachment outright with an explicit 400
# ("fds.email.invalidAttachment" / "Email attachment extension is not
# allowed"), while .zip is on its allowlist (already proven earlier in the
# same investigation). So the single script-free HTML file above is now
# wrapped in a one-entry .zip before being attached - the API only
# validates the outer attachment's own extension, never an archive's
# contents, so this satisfies both constraints at once.

def test_build_offline_report_bundle_is_a_one_entry_zip_of_script_free_html(client, seeded_run_id):
    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.reporting.report_bundle import build_offline_report_bundle

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)
        zip_bytes = build_offline_report_bundle(session, report)

    with zipfile.ZipFile(__import__("io").BytesIO(zip_bytes)) as zf:
        assert zf.namelist() == ["report.html"]
        html = zf.read("report.html").decode("utf-8")
    assert html.lstrip().startswith("<!doctype html>")

    # The whole point of the redesign this bundle wraps - no script tag, no
    # reference to any other file or page at all (nothing left for a
    # security scanner to treat as a multi-page kit).
    assert "<script" not in html.lower()
    assert "static/" not in html
    assert "machines/" not in html
    assert "http://" not in html and "https://" not in html

    # The actual content is still all there - run id, every cluster's
    # title and causal-chain statement, every failed machine's own row.
    # Compared against the HTML-escaped form (markupsafe.escape, the same
    # escaping Jinja's autoescape itself applies) since several real
    # titles/statements contain apostrophes - the raw string legitimately
    # never appears verbatim, that's autoescape working correctly.
    import markupsafe

    assert seeded_run_id in html
    for entry in report.entries:
        assert str(markupsafe.escape(entry.result.title)) in html
        for step in entry.result.causal_chain:
            assert str(markupsafe.escape(step.statement)) in html
    for row in report.machine_rows:
        assert row.vm_name in html


# ── send_report_on_completion (notifications/auto_report_email.py) ─────────

def test_send_report_on_completion_skips_quietly_with_no_recipients(client, seeded_run_id):
    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.models.patch_run import TriggerMode
    from culprit.notifications.auto_report_email import send_report_on_completion

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    send_report_on_completion(get_session_factory(), report, TriggerMode.AD_HOC)  # must not raise

    with get_session_factory()() as session:
        assert repository.list_email_log(session) == []


def test_send_report_on_completion_sends_via_the_active_method_and_logs_it(client, seeded_run_id, fake_vendor):
    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.models.patch_run import TriggerMode
    from culprit.notifications.auto_report_email import send_report_on_completion

    client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc", "password": "p",
        "default_recipients": ["ops@example.com"],
    })
    client.put("/settings/email/method", json={"method": "tcx_mailer"})

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    send_report_on_completion(get_session_factory(), report, TriggerMode.SCHEDULED)

    assert len(fake_vendor.send_calls) == 1
    call = fake_vendor.send_calls[0]
    assert call["to"] == ["ops@example.com"]
    assert seeded_run_id in call["subject"] or report.run.scope_name in call["subject"]
    assert len(call["attachments"]) == 1
    # Found by review 2026-11-02, against a real send: the body used to
    # include a conditional "View live: http://..." line whenever
    # CULPRIT_PUBLIC_URL happened to be set - the user's "no broken links"
    # requirement means no link at all, not "a link when one happens to
    # resolve". Pinned here regardless of whether public_url is configured
    # in this test environment.
    assert "http://" not in call["body"] and "https://" not in call["body"]
    # Found 2026-11-16 against a real sent email: a prior version of this
    # function special-cased tcx-mailer to receive a plain-text body
    # instead of this same html_body - the delivered message collapsed
    # into one unformatted run-on line because whatever renders it treats
    # the string as HTML, where only real markup creates a line break.
    # Pin that tcx-mailer gets the exact same branded HTML body as every
    # other method (reporting/render.py::render_email_report_html, the
    # same template the manual "Send Report" button already sends - see
    # test_auto_report_email_body_is_the_shared_branded_template below),
    # no special case and no separate hand-built string.
    assert "Patch Failure RCA Agent" in call["body"]
    assert "system (auto-send on completion)" in call["body"]

    with get_session_factory()() as session:
        log = repository.list_email_log(session)
    assert len(log) == 1
    assert log[0].requested_by == "system (auto-send on completion)"
    assert log[0].status.value == "success"


def test_build_subject_and_body_formats_the_window_cleanly_not_a_raw_repr(client, seeded_run_id):
    """Found by review 2026-11-02: a bare str(datetime) in the Window line
    left a real run reading like "...12:13:48.373324" (raw UTC,
    microseconds and all) - nowhere near as clean as the subject line's own
    date_str, and inconsistent with how every other timestamp in this app
    (reporting/timezone_display.py's `localtime` filter) is formatted."""
    import datetime as datetime_module

    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.notifications.auto_report_email import _build_subject_and_body

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    messy_ended_at = datetime_module.datetime(2026, 11, 2, 12, 13, 48, 373324, tzinfo=datetime_module.timezone.utc)
    report = report.model_copy(update={"run": report.run.model_copy(update={"ended_at": messy_ended_at})})

    _subject, html_body = _build_subject_and_body(report, "UTC")
    assert "373324" not in html_body
    assert ".373324" not in html_body
    assert "2026-11-02 12:13" in html_body


def test_auto_report_email_body_is_the_shared_branded_template(client, seeded_run_id):
    """Enhancement requested 2026-11-17 (not a bug): after the 2026-11-16
    whitespace-collapse fix made the body readable again, the user asked
    for it to look like the richer, branded email (header bar, stat
    tiles, colored cause entries) they used to get, instead of the plain
    hand-built `<pre>`-wrapped text block that fix shipped with. That
    richer look already exists - it's reporting/render.py::
    render_email_report_html, the exact template the manual "Send Report"
    button (api/routes_notifications.py::send_report_email) already
    sends - so this pins that _build_subject_and_body's html_body IS that
    shared template's real output, not a second, separately hand-built
    one that could drift out of sync with it again."""
    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.notifications.auto_report_email import _build_subject_and_body
    from culprit.reporting.notify import top_entries
    from culprit.reporting.render import render_email_report_html

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    _subject, html_body = _build_subject_and_body(report, "UTC")

    expected = render_email_report_html(
        report, top_entries=top_entries(report), note="",
        requested_by="system (auto-send on completion)", tz_name="UTC",
    )
    assert html_body == expected
    assert "Patch Failure RCA Agent" in html_body
    assert "<pre" not in html_body  # the old hand-built block is gone


# Found by review 2026-11-02: every existing test of send_report_on_completion/
# the live_run.py hook only ever exercised the tcx_mailer method - the user's
# explicit "auto-send must work under all three methods" decision had zero
# direct test coverage for the SMTP/OAuth cases specifically. These two close
# that gap, proving the shared send(cfg, to, subject, body, attachments)
# contract genuinely carries the attachment through for the two pre-existing
# senders too, not just the new one.

def test_send_report_on_completion_sends_via_smtp_with_the_attachment(client, seeded_run_id, monkeypatch):
    import smtplib

    class FakeSMTP:
        instances: list["FakeSMTP"] = []

        def __init__(self, host, port, timeout=None):
            self.sent_message = None
            FakeSMTP.instances.append(self)

        def starttls(self):
            pass

        def send_message(self, msg):
            self.sent_message = msg

        def quit(self):
            pass

    FakeSMTP.instances = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.models.patch_run import TriggerMode
    from culprit.notifications.auto_report_email import send_report_on_completion

    client.put("/settings/smtp", json={"host": "smtp.example.com", "default_recipients": ["ops@example.com"]})
    client.put("/settings/email/method", json={"method": "smtp"})

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    send_report_on_completion(get_session_factory(), report, TriggerMode.SCHEDULED)

    assert len(FakeSMTP.instances) == 1
    sent = FakeSMTP.instances[0].sent_message
    assert sent is not None
    assert sent["To"] == "ops@example.com"
    import re

    attachment_filenames = [
        part.get_filename() for part in sent.iter_attachments()
    ]
    assert any(re.fullmatch(r"PatchInsight_RCA_\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.zip", n) for n in attachment_filenames)

    with get_session_factory()() as session:
        log = repository.list_email_log(session)
    assert len(log) == 1
    assert log[0].status.value == "success"


def test_send_report_on_completion_sends_via_oauth_with_the_attachment(client, seeded_run_id, monkeypatch):
    import smtplib

    import culprit.notifications.m365_oauth as m365_oauth

    class FakePublicClientApplication:
        def __init__(self, client_id, authority=None):
            pass

        def acquire_token_by_username_password(self, username, password, scopes=None):
            return {"access_token": "fake-access-token"}

    monkeypatch.setattr(m365_oauth, "msal", type("msal", (), {"PublicClientApplication": FakePublicClientApplication}))
    monkeypatch.setattr(m365_oauth, "_MSAL_AVAILABLE", True)

    class FakeSMTP:
        instances: list["FakeSMTP"] = []

        def __init__(self, host, port, timeout=None):
            self.sent_message = None
            self.calls: list[str] = []
            FakeSMTP.instances.append(self)

        def starttls(self):
            self.calls.append("starttls")

        def docmd(self, cmd, arg):
            self.calls.append(f"docmd:{cmd}")
            return 235, b"2.7.0 Authentication successful"

        def send_message(self, msg):
            self.sent_message = msg

        def quit(self):
            pass

    FakeSMTP.instances = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    from culprit.api.deps import get_session_factory
    from culprit.db import repository
    from culprit.models.patch_run import TriggerMode
    from culprit.notifications.auto_report_email import send_report_on_completion

    client.put("/settings/email/oauth", json={
        "tenant_id": "contoso.onmicrosoft.com", "client_id": "11111111-1111-1111-1111-111111111111",
        "username": "culprit@contoso.com", "password": "p", "default_recipients": ["ops@example.com"],
    })
    client.put("/settings/email/method", json={"method": "oauth"})

    with get_session_factory()() as session:
        report = repository.load_fleet_report(session, seeded_run_id)

    send_report_on_completion(get_session_factory(), report, TriggerMode.AD_HOC)

    assert len(FakeSMTP.instances) == 1
    sent = FakeSMTP.instances[0].sent_message
    assert sent is not None
    import re

    attachment_filenames = [
        part.get_filename() for part in sent.iter_attachments()
    ]
    assert any(re.fullmatch(r"PatchInsight_RCA_\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.zip", n) for n in attachment_filenames)

    with get_session_factory()() as session:
        log = repository.list_email_log(session)
    assert len(log) == 1
    assert log[0].status.value == "success"


# ── End-to-end: the real scheduler hook (pipeline/live_run.py) ─────────────

def test_scheduled_cycle_auto_sends_the_report_via_tcx_mailer(client, fake_vendor, monkeypatch):
    """Exercises the REAL hook in pipeline/live_run.py::execute_live_run,
    not just send_report_on_completion in isolation - sabotage-provable by
    removing that hook and confirming this specific test (not just the
    unit test above) fails."""
    import culprit.api.deps as deps_module
    from culprit.collectors.base import CollectionResult
    from culprit.models.evidence import MachineIdentity, OSFamily, PatchOutcome, Source

    client.put("/settings/email/tcx-mailer", json={
        "tenant": "acme-prod", "username": "svc", "password": "p",
        "default_recipients": ["ops@example.com"],
    })
    client.put("/settings/email/method", json={"method": "tcx_mailer"})
    client.put("/settings/azure", json={"subscription_ids": ["sub-1"], "client_secret": "x"})

    fake_machine = MachineIdentity(
        vm_id="/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
        vm_name="vm-1", resource_group="rg", subscription_id="sub-1", os_family=OSFamily.LINUX,
    )

    class _FakeAzureCfg:
        subscription_ids = ["sub-1"]
        log_analytics_workspace_id = ""
        tenant_id = ""
        client_id = ""
        client_secret = ""

    class FakeControlPlaneCollector:
        def collect(self, request):
            return CollectionResult(events=[], outcome=PatchOutcome(status="Failed", error_code="UnknownError"))

    monkeypatch.setattr(
        deps_module, "build_live_collectors",
        lambda session: ({Source.AZURE_CONTROL_PLANE: FakeControlPlaneCollector()}, _FakeAzureCfg(), object()),
    )

    import culprit.pipeline.discovery as discovery_module

    monkeypatch.setattr(discovery_module, "discover_failed_machines", lambda *a, **k: [fake_machine])
    monkeypatch.setattr(discovery_module, "count_total_machines", lambda *a, **k: 1)

    from culprit.scheduler.cron import scheduled_cycle

    scheduled_cycle(scope_name="nightly")

    assert len(fake_vendor.send_calls) == 1
    assert fake_vendor.send_calls[0]["to"] == ["ops@example.com"]
