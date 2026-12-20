"""culprit/serverless/blob_repository.py - the Postgres-free serverless
deployment's persistence layer. Tested against a fake in-memory blob store
(monkeypatches culprit.serverless.blob_store's module-level get_json/
put_json/list_json/put_bytes/generate_sas_url) rather than mocking the
Azure SDK or standing up Azurite - blob_repository.py and blob_settings.py
only ever call those module-level functions, never the SDK directly, so
faking them exercises blob_repository's REAL logic (including
blob_store.update_json's real ETag-conditional retry loop, since that
function is untouched - only the get_json/put_json it calls underneath
are faked)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from culprit.db.models import RunStage
from culprit.models.evidence import EvidenceBundle, MachineIdentity, OSFamily, PatchOutcome, Source
from culprit.models.patch_run import PatchRun, TriggerMode
from culprit.models.rca import CauseFamily, RCAResult, ResultOrigin
from culprit.pipeline.fingerprint import cluster_run
from culprit.serverless import blob_repository, blob_store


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

    def generate_sas_url(self, container, path, *, expiry_days=None):
        return f"https://fake.blob.core.windows.net/{container}/{path}?sig=fake"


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


def _bundle(name: str, error_code: str = "PackageManagerFailure") -> EvidenceBundle:
    return EvidenceBundle(
        run_id="run-1",
        machine=_machine(name),
        outcome=PatchOutcome(status="Failed", error_code=error_code),
        timeline=[],
        collection_started_at=datetime.now(timezone.utc),
    )


def _run(run_id: str = "run-1", *, started_at=None) -> PatchRun:
    return PatchRun(
        run_id=run_id,
        maintenance_configuration_id="mc-1",
        subscription_id="sub-1",
        scope_name="scheduled",
        started_at=started_at or datetime(2026, 12, 1, tzinfo=timezone.utc),
        total_machines=3,
        trigger_mode=TriggerMode.SCHEDULED,
    )


def _rca_result(cluster_id: str, cause_family=CauseFamily.AGENT_EXTENSION) -> RCAResult:
    return RCAResult(
        cluster_id=cluster_id, origin=ResultOrigin.DEEP_RCA, cause_family=cause_family,
        title="diagnosed", confidence=0.3,
    )


# ── Runs ──────────────────────────────────────────────────────────────────

def test_save_run_creates_the_record_and_an_index_entry(fake_store):
    run = _run()

    record = blob_repository.save_run(run, stage=RunStage.STARTED)

    assert record["run_id"] == "run-1"
    assert record["scope_name"] == "scheduled"
    assert record["stage"] == "started"
    assert record["total_machines"] == 3

    index, _etag = fake_store.get_json("culprit-runs", "index/runs-by-recency.json")
    assert [e["run_id"] for e in index["entries"]] == ["run-1"]


def test_save_run_is_idempotent_and_only_updates_stage_on_a_second_call(fake_store):
    run = _run()
    first = blob_repository.save_run(run, stage=RunStage.STARTED)
    second = blob_repository.save_run(run, stage=RunStage.STARTED)

    assert first["created_at"] == second["created_at"]


def test_update_run_stage_updates_fields_and_the_index(fake_store):
    run = _run()
    blob_repository.save_run(run, stage=RunStage.STARTED)

    ended_at = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
    blob_repository.update_run_stage(run.run_id, RunStage.COMPLETE, ended_at=ended_at, failed_machines=2)

    record, _etag = fake_store.get_json("culprit-runs", "runs/run-1/run.json")
    assert record["stage"] == "complete"
    assert record["failed_machines"] == 2
    assert record["ended_at"] == ended_at.isoformat()

    index, _etag = fake_store.get_json("culprit-runs", "index/runs-by-recency.json")
    assert index["entries"][0]["stage"] == "complete"


def test_update_run_stage_is_a_no_op_for_a_run_that_was_never_saved(fake_store):
    blob_repository.update_run_stage("never-saved", RunStage.COMPLETE)  # must not raise

    record, _etag = fake_store.get_json("culprit-runs", "runs/never-saved/run.json")
    assert record is None


# ── Clusters + RCA results ───────────────────────────────────────────────

def test_save_cluster_then_save_rca_result_merge_into_one_blob(fake_store):
    run = _run()
    blob_repository.save_run(run)
    [cluster] = cluster_run(run.run_id, [_bundle("vm-1"), _bundle("vm-2")])

    blob_repository.save_cluster(cluster)
    blob_repository.save_rca_result(run.run_id, _rca_result(cluster.cluster_id), consecutive_cycles=2)

    record, _etag = fake_store.get_json("culprit-runs", f"runs/run-1/clusters/{cluster.cluster_id}.json")
    assert record["cluster_key"] == cluster.cluster_key
    assert record["rca_result"]["cause_family"] == "agent_extension"
    assert record["rca_result"]["consecutive_cycles"] == 2


def test_save_cluster_adds_its_key_to_the_runs_index(fake_store):
    run = _run()
    blob_repository.save_run(run)
    [cluster] = cluster_run(run.run_id, [_bundle("vm-1")])

    blob_repository.save_cluster(cluster)

    index, _etag = fake_store.get_json("culprit-runs", "index/runs-by-recency.json")
    entry = next(e for e in index["entries"] if e["run_id"] == "run-1")
    assert cluster.cluster_key in entry["cluster_keys"]


def test_save_cluster_does_not_overwrite_an_already_saved_cluster(fake_store):
    run = _run()
    blob_repository.save_run(run)
    [cluster] = cluster_run(run.run_id, [_bundle("vm-1")])
    blob_repository.save_cluster(cluster)
    blob_repository.save_rca_result(run.run_id, _rca_result(cluster.cluster_id))

    blob_repository.save_cluster(cluster)  # a second save (e.g. idempotent checkpoint replay)

    record, _etag = fake_store.get_json("culprit-runs", f"runs/run-1/clusters/{cluster.cluster_id}.json")
    assert record["rca_result"] is not None  # must not have been clobbered back to None


# ── Machine outcomes ─────────────────────────────────────────────────────

def test_save_machine_outcomes_persists_every_bundle(fake_store):
    bundles = [_bundle("vm-1"), _bundle("vm-2")]

    blob_repository.save_machine_outcomes("run-1", "key-1", bundles)

    for name in ("vm-1", "vm-2"):
        vm_id = _machine(name).vm_id
        record, _etag = fake_store.get_json("culprit-runs", f"runs/run-1/machines/{vm_id}.json")
        assert record["status"] == "Failed"
        assert record["cluster_key"] == "key-1"


# ── Recurrence ───────────────────────────────────────────────────────────

def test_historical_cluster_keys_returns_prior_runs_most_recent_first(fake_store):
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    clusters_by_run = {}
    for i, run_id in enumerate(["run-A", "run-B", "run-C"]):
        run = _run(run_id, started_at=base + timedelta(days=i))
        blob_repository.save_run(run)
        [cluster] = cluster_run(run_id, [_bundle(f"vm-{run_id}", error_code=f"Error{i}")])
        blob_repository.save_cluster(cluster)
        clusters_by_run[run_id] = cluster.cluster_key

    history = blob_repository.historical_cluster_keys("run-C")

    # run-B is more recent than run-A - must come first in the returned list.
    assert history == [[clusters_by_run["run-B"]], [clusters_by_run["run-A"]]]


def test_historical_cluster_keys_excludes_runs_that_are_not_actually_older(fake_store):
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    run_old = _run("run-old", started_at=base)
    run_new = _run("run-new", started_at=base + timedelta(days=1))
    blob_repository.save_run(run_old)
    blob_repository.save_run(run_new)
    [cluster_old] = cluster_run("run-old", [_bundle("vm-old")])
    [cluster_new] = cluster_run("run-new", [_bundle("vm-new")])
    blob_repository.save_cluster(cluster_old)
    blob_repository.save_cluster(cluster_new)

    history = blob_repository.historical_cluster_keys("run-old")

    assert history == []  # run-new is NEWER than run-old, must not show up as "history" for it


def test_historical_cluster_keys_returns_empty_for_an_unknown_run(fake_store):
    assert blob_repository.historical_cluster_keys("does-not-exist") == []


# ── Fleet report ─────────────────────────────────────────────────────────

def test_load_fleet_report_reconstructs_entries_and_machine_rows(fake_store):
    run = _run()
    blob_repository.save_run(run, stage=RunStage.STARTED)
    bundles = [_bundle("vm-1"), _bundle("vm-2")]
    [cluster] = cluster_run(run.run_id, bundles)
    blob_repository.save_cluster(cluster)
    blob_repository.save_rca_result(run.run_id, _rca_result(cluster.cluster_id))
    blob_repository.save_machine_outcomes(run.run_id, cluster.cluster_key, bundles)
    blob_repository.update_run_stage(run.run_id, RunStage.COMPLETE, ended_at=datetime.now(timezone.utc))

    report = blob_repository.load_fleet_report(run.run_id)

    assert report is not None
    assert report.total_clusters == 1
    assert report.total_failed == 2
    assert len(report.machine_rows) == 2
    assert {r.vm_name for r in report.machine_rows} == {"vm-1", "vm-2"}


def test_load_fleet_report_skips_a_cluster_with_no_rca_result_yet(fake_store):
    run = _run()
    blob_repository.save_run(run)
    [cluster] = cluster_run(run.run_id, [_bundle("vm-1")])
    blob_repository.save_cluster(cluster)  # no save_rca_result call - still mid-pipeline

    report = blob_repository.load_fleet_report(run.run_id)

    assert report.total_clusters == 0


def test_load_fleet_report_attaches_a_trend_against_the_previous_completed_run(fake_store):
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)

    run1 = _run("run-1", started_at=base)
    blob_repository.save_run(run1)
    [c1] = cluster_run("run-1", [_bundle("vm-1"), _bundle("vm-2")])
    blob_repository.save_cluster(c1)
    blob_repository.save_rca_result("run-1", _rca_result(c1.cluster_id))
    blob_repository.save_machine_outcomes("run-1", c1.cluster_key, [_bundle("vm-1"), _bundle("vm-2")])
    blob_repository.update_run_stage("run-1", RunStage.COMPLETE, ended_at=base)

    run2 = _run("run-2", started_at=base + timedelta(days=1))
    blob_repository.save_run(run2)
    [c2] = cluster_run("run-2", [_bundle("vm-3")])
    blob_repository.save_cluster(c2)
    blob_repository.save_rca_result("run-2", _rca_result(c2.cluster_id))
    blob_repository.save_machine_outcomes("run-2", c2.cluster_key, [_bundle("vm-3")])
    blob_repository.update_run_stage("run-2", RunStage.COMPLETE, ended_at=base + timedelta(days=1))

    report = blob_repository.load_fleet_report("run-2")

    assert report.trend is not None
    assert report.trend.previous_run_id == "run-1"
    assert report.trend.failed_delta == 1 - 2


def test_load_fleet_report_returns_none_for_an_unknown_run(fake_store):
    assert blob_repository.load_fleet_report("does-not-exist") is None


# ── Installation report ──────────────────────────────────────────────────

def test_save_and_load_installation_report_round_trips(fake_store):
    from culprit.models.installation_report import InstallationOutcomeRow, InstallationStatus

    run = _run()
    blob_repository.save_run(run)
    rows = [
        InstallationOutcomeRow(
            vm_id=_machine("vm-1").vm_id, vm_name="vm-1", subscription_id="s", resource_group="rg",
            status=InstallationStatus.SUCCEEDED,
        ),
        InstallationOutcomeRow(
            vm_id=_machine("vm-2").vm_id, vm_name="vm-2", subscription_id="s", resource_group="rg",
            status=InstallationStatus.FAILED,
        ),
    ]

    assert blob_repository.installation_report_exists(run.run_id) is False

    blob_repository.save_installation_report(run.run_id, rows, excluded_count=1)

    assert blob_repository.installation_report_exists(run.run_id) is True
    loaded = blob_repository.load_installation_report(run.run_id)
    assert loaded is not None
    assert len(loaded.rows) == 2
    assert loaded.excluded_count == 1


# ── Pre-flight findings ──────────────────────────────────────────────────

def test_save_and_load_preflight_findings_round_trip_sorted_by_vm_name(fake_store):
    from culprit.models.preflight import PreflightFinding

    findings = [
        PreflightFinding(
            machine=_machine("vm-z"), result=_rca_result("c-z"),
            scanned_at=datetime.now(timezone.utc),
        ),
        PreflightFinding(
            machine=_machine("vm-a"), result=_rca_result("c-a"),
            scanned_at=datetime.now(timezone.utc),
        ),
    ]

    blob_repository.save_preflight_findings(findings)
    loaded = blob_repository.latest_preflight_findings()

    assert [f.machine.vm_name for f in loaded] == ["vm-a", "vm-z"]


def test_latest_preflight_findings_is_empty_when_nothing_was_ever_scanned(fake_store):
    assert blob_repository.latest_preflight_findings() == []
