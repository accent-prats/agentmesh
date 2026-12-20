"""Orchestrator auto-split on cluster_is_uniform=False (2026-12-20,
proposal P1) - the structural fix for a real complaint: a 3-machine
cluster that had 3 genuinely different root causes got one shared,
generic finding, because deep RCA only ever reasoned about one
representative machine's evidence.

A fake RCA agent simulates the model recognizing non-uniformity on the
first (merged) call over all 3 machines, then returning a genuinely
distinct finding per machine on the individually-re-diagnosed follow-up
calls the orchestrator makes once it force-splits the cluster into
singletons - proving the split actually happens, singletons are
diagnosed independently (not just a cosmetic re-labeling of the same
shared answer), and the pipeline never loops on it.
"""
from __future__ import annotations

from datetime import datetime, timezone

from culprit.models.evidence import EvidenceBundle, MachineIdentity, OSFamily, PatchOutcome, Source, TimelineEvent
from culprit.models.patch_run import PatchRun, TriggerMode
from culprit.models.rca import CausalStep, RCAResult, ResultOrigin
from culprit.models.taxonomy import CauseFamily
from culprit.pipeline.orchestrator import Pipeline


def _run() -> PatchRun:
    return PatchRun(
        run_id="run-split-1",
        maintenance_configuration_id="mc-1",
        subscription_id="s",
        scope_name="test-scope",
        started_at=datetime.now(timezone.utc),
        total_machines=3,
        trigger_mode=TriggerMode.AD_HOC,
    )


def _bundle(name: str) -> EvidenceBundle:
    machine = MachineIdentity(
        vm_id=f"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{name}",
        vm_name=name, resource_group="rg", subscription_id="s", os_family=OSFamily.LINUX,
    )
    # Identical error_code/no preconditions/no extension findings on
    # purpose - these 3 machines fingerprint identically (so they start in
    # ONE cluster) despite being given genuinely different findings below,
    # mirroring the real scenario: a shared, generic control-plane error
    # code that doesn't actually prove a shared root cause.
    outcome = PatchOutcome(status="Failed", error_code="0x8024401c")
    events = [
        TimelineEvent(
            ts=datetime.now(timezone.utc), source=Source.AZURE_CONTROL_PLANE, kind="patch_result",
            summary=f"{name} failed", detail={}, raw_ref=f"ref:{name}",
        )
    ]
    return EvidenceBundle(run_id="run-split-1", machine=machine, outcome=outcome, timeline=events, collection_started_at=datetime.now(timezone.utc))


class _FakeSplittingAgent:
    def __init__(self):
        self.calls: list[int] = []  # cluster.size seen, in call order

    def diagnose(self, cluster, representative, near_misses=None, retrieval_context="", members=None):
        self.calls.append(cluster.size)
        if cluster.size > 1:
            return RCAResult(
                cluster_id=cluster.cluster_id, origin=ResultOrigin.DEEP_RCA,
                cause_family=CauseFamily.NETWORK_PATH, title="placeholder - cluster is not actually uniform",
                causal_chain=[CausalStep(order=1, statement="placeholder", evidence_refs=[f"ref:{representative.machine.vm_name}"])],
                confidence=0.5, cluster_is_uniform=False,
                non_uniform_note="vm-2 and vm-3 each show their own distinct evidence, not a shared network issue",
            )
        vm_name = representative.machine.vm_name
        cause = {"vm-1": CauseFamily.SOURCE_ENTITLEMENT, "vm-2": CauseFamily.AGENT_EXTENSION, "vm-3": CauseFamily.WINDOW_SCHEDULING}[vm_name]
        return RCAResult(
            cluster_id=cluster.cluster_id, origin=ResultOrigin.DEEP_RCA,
            cause_family=cause, title=f"Real distinct cause for {vm_name}",
            causal_chain=[CausalStep(order=1, statement=f"{vm_name}'s own evidence shows it", evidence_refs=[f"ref:{vm_name}"])],
            confidence=0.8, cluster_is_uniform=True,
        )


def test_a_non_uniform_cluster_is_split_into_one_diagnosis_per_machine(session_factory):
    bundles = [_bundle("vm-1"), _bundle("vm-2"), _bundle("vm-3")]
    agent = _FakeSplittingAgent()
    pipeline = Pipeline(session_factory=session_factory, rca_agent=agent)

    output = pipeline.run(_run(), bundles)

    # The merged 3-machine cluster was tried once (and rejected), then 3
    # singleton re-diagnoses - never one shared finding forced onto all 3,
    # and no further splitting (a singleton can't split again).
    assert agent.calls == [3, 1, 1, 1]
    assert len(output.diagnosed) == 3
    assert {d.cluster.size for d in output.diagnosed} == {1}

    by_vm = {d.cluster.members[0].vm_name: d for d in output.diagnosed}
    assert by_vm["vm-1"].result.title == "Real distinct cause for vm-1"
    assert by_vm["vm-2"].result.title == "Real distinct cause for vm-2"
    assert by_vm["vm-3"].result.title == "Real distinct cause for vm-3"
    assert by_vm["vm-1"].result.cause_family == CauseFamily.SOURCE_ENTITLEMENT
    assert by_vm["vm-2"].result.cause_family == CauseFamily.AGENT_EXTENSION
    assert by_vm["vm-3"].result.cause_family == CauseFamily.WINDOW_SCHEDULING
    # None of the final, persisted results are the rejected placeholder.
    assert all(d.result.cluster_is_uniform for d in output.diagnosed)


def test_a_uniform_multi_machine_cluster_is_never_split(session_factory):
    """The common case this whole design optimizes for: when the model
    agrees the cluster genuinely is uniform, nothing is split - one
    shared finding for all members, exactly as before this feature."""

    class _FakeUniformAgent:
        def __init__(self):
            self.calls = 0

        def diagnose(self, cluster, representative, near_misses=None, retrieval_context="", members=None):
            self.calls += 1
            return RCAResult(
                cluster_id=cluster.cluster_id, origin=ResultOrigin.DEEP_RCA,
                cause_family=CauseFamily.CAPACITY, title="Genuinely shared cause",
                causal_chain=[CausalStep(order=1, statement="shared", evidence_refs=[f"ref:{representative.machine.vm_name}"])],
                confidence=0.8, cluster_is_uniform=True,
            )

    bundles = [_bundle("vm-1"), _bundle("vm-2"), _bundle("vm-3")]
    agent = _FakeUniformAgent()
    pipeline = Pipeline(session_factory=session_factory, rca_agent=agent)

    output = pipeline.run(_run(), bundles)

    assert agent.calls == 1
    assert len(output.diagnosed) == 1
    assert output.diagnosed[0].cluster.size == 3
