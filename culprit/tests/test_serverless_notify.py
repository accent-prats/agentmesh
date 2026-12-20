"""culprit/serverless/notify.py - the Postgres-free serverless
deployment's auto-email step. Builds a real FleetReport via
blob_repository (against the same fake in-memory blob store pattern as
test_serverless_blob_repository.py) rather than hand-constructing one,
so these tests exercise the real save -> load -> email pipeline, not an
artificial fixture that happens to satisfy the function signature."""
from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

import pytest

import culprit.config as config_module
from culprit.db.models import RunStage
from culprit.models.evidence import EvidenceBundle, MachineIdentity, OSFamily, PatchOutcome
from culprit.models.patch_run import PatchRun, TriggerMode
from culprit.models.rca import CauseFamily, RCAResult, ResultOrigin
from culprit.pipeline.fingerprint import cluster_run
from culprit.serverless import blob_repository, blob_store, notify


class FakeBlobStore:
    def __init__(self):
        self._data: dict[tuple[str, str], tuple[dict, str]] = {}
        self._etag_counter = 0

    def _next_etag(self) -> str:
        self._etag_counter += 1
        return f"etag-{self._etag_counter}"

    def get_json(self, container, path):
        entry = self._data.get((container, path))
        if entry is None:
            return None, None
        return entry

    def put_json(self, container, path, data, *, expected_etag=None):
        from azure.core.exceptions import ResourceModifiedError

        current = self._data.get((container, path))
        if expected_etag is not None:
            current_etag = current[1] if current else None
            if current_etag != expected_etag:
                raise ResourceModifiedError("etag mismatch")
        new_etag = self._next_etag()
        self._data[(container, path)] = (data, new_etag)
        return new_etag

    def list_json(self, container, prefix):
        return [data for (c, p), (data, _etag) in self._data.items() if c == container and p.startswith(prefix)]

    def put_bytes(self, container, path, data, *, content_type="application/octet-stream"):
        self._data[(container, path)] = ({"__bytes__": data, "content_type": content_type}, self._next_etag())
        return None

    def generate_sas_url(self, container, path, *, expiry_days=None):
        return f"https://fake.blob.core.windows.net/{container}/{path}?sig=fake"

    def has_bytes(self, container, path) -> bool:
        entry = self._data.get((container, path))
        return entry is not None and "__bytes__" in entry[0]


@pytest.fixture
def fake_store(monkeypatch):
    fake = FakeBlobStore()
    monkeypatch.setattr(blob_store, "get_json", fake.get_json)
    monkeypatch.setattr(blob_store, "put_json", fake.put_json)
    monkeypatch.setattr(blob_store, "list_json", fake.list_json)
    monkeypatch.setattr(blob_store, "put_bytes", fake.put_bytes)
    monkeypatch.setattr(blob_store, "generate_sas_url", fake.generate_sas_url)
    return fake


def _machine(name: str) -> MachineIdentity:
    return MachineIdentity(
        vm_id=f"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{name}",
        vm_name=name,
        resource_group="rg",
        subscription_id="s",
        os_family=OSFamily.LINUX,
    )


def _bundle(name: str) -> EvidenceBundle:
    return EvidenceBundle(
        run_id="run-1",
        machine=_machine(name),
        outcome=PatchOutcome(status="Failed", error_code="PackageManagerFailure"),
        timeline=[],
        collection_started_at=datetime.now(timezone.utc),
    )


def _complete_fleet_report(run_id: str = "run-1"):
    run = PatchRun(
        run_id=run_id, maintenance_configuration_id="mc-1", subscription_id="sub-1",
        scope_name="scheduled", started_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
        total_machines=1, trigger_mode=TriggerMode.SCHEDULED,
    )
    blob_repository.save_run(run)
    bundles = [_bundle("vm-1")]
    [cluster] = cluster_run(run_id, bundles)
    blob_repository.save_cluster(cluster)
    result = RCAResult(
        cluster_id=cluster.cluster_id, origin=ResultOrigin.DEEP_RCA, cause_family=CauseFamily.AGENT_EXTENSION,
        title="diagnosed", confidence=0.3,
    )
    blob_repository.save_rca_result(run_id, result)
    blob_repository.save_machine_outcomes(run_id, cluster.cluster_key, bundles)
    blob_repository.update_run_stage(run_id, RunStage.COMPLETE, ended_at=datetime.now(timezone.utc))
    return blob_repository.load_fleet_report(run_id)


def _with_settings(monkeypatch, **overrides):
    monkeypatch.setattr(config_module, "settings", dataclasses.replace(config_module.settings, **overrides))


def test_build_offline_report_bundle_env_produces_a_one_entry_zip(fake_store):
    report = _complete_fleet_report()

    data = notify.build_offline_report_bundle_env(report)

    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert zf.namelist() == ["report.html"]
        html = zf.read("report.html").decode("utf-8")
        assert "http://" not in html and "https://" not in html  # same no-links guarantee as the Docker path


def test_send_report_on_completion_env_skips_quietly_with_no_recipients(fake_store, monkeypatch):
    _with_settings(monkeypatch, mail_recipient_list=())
    report = _complete_fleet_report()

    sent = {"called": False}
    monkeypatch.setattr(
        "culprit.notifications.tcx_mailer_adapter.send_tcx_mailer",
        lambda *a, **k: sent.update(called=True) or (True, "ok"),
    )

    notify.send_report_on_completion_env(report, TriggerMode.SCHEDULED)

    assert sent["called"] is False
    # Nothing uploaded either - there was nothing to send.
    assert fake_store.has_bytes("culprit-runs", "runs/run-1/report.zip") is False


def test_send_report_on_completion_env_sends_and_uploads_the_zip_to_blob(fake_store, monkeypatch):
    _with_settings(
        monkeypatch,
        mail_recipient_list=("oncall@arcserve.com",),
        tcx_mailer_tenant="arcserve",
        tcx_mailer_username="svc",
    )
    report = _complete_fleet_report()

    calls = []

    def fake_send(cfg, to, subject, body, attachments=None):
        calls.append({"cfg": cfg, "to": to, "subject": subject, "attachments": attachments})
        return True, "sent"

    monkeypatch.setattr("culprit.notifications.tcx_mailer_adapter.send_tcx_mailer", fake_send)

    notify.send_report_on_completion_env(report, TriggerMode.SCHEDULED)

    assert len(calls) == 1
    assert calls[0]["to"] == ["oncall@arcserve.com"]
    assert calls[0]["attachments"]  # the zip was attached, same as the Docker path
    assert fake_store.has_bytes("culprit-runs", "runs/run-1/report.zip") is True


def test_send_report_on_completion_env_never_raises_even_if_sending_fails(fake_store, monkeypatch):
    _with_settings(monkeypatch, mail_recipient_list=("oncall@arcserve.com",))
    report = _complete_fleet_report()

    def boom(*a, **k):
        raise RuntimeError("vendor relay unreachable")

    monkeypatch.setattr("culprit.notifications.tcx_mailer_adapter.send_tcx_mailer", boom)

    notify.send_report_on_completion_env(report, TriggerMode.SCHEDULED)  # must not raise


def test_upload_report_zip_and_report_zip_sas_url(fake_store):
    url = notify.upload_report_zip("run-1", b"fake zip bytes")

    assert "runs/run-1/report.zip" in url
    assert fake_store.has_bytes("culprit-runs", "runs/run-1/report.zip") is True

    # A fresh SAS URL can be minted later too, without re-uploading.
    second_url = notify.report_zip_sas_url("run-1")
    assert "runs/run-1/report.zip" in second_url
