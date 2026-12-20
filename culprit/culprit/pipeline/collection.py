"""Fan-out collection: run every configured collector against every
machine in a patch run, in parallel, and merge each machine's results into
one EvidenceBundle (proposal Section 4, "Collect" step).

Kept separate from the orchestrator so the orchestrator itself can be
exercised in tests against pre-built EvidenceBundles (e.g. from
culprit/demo/generate_scenario.py) without needing live collectors wired
up - the orchestrator doesn't know or care whether a bundle came from here
or from a fixture.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from culprit.collectors.base import CollectionRequest, CollectionResult, Collector
from culprit.models.evidence import EvidenceBundle, MachineIdentity, OSFamily, Source
from culprit.pipeline.normalize import merge_bundle

log = logging.getLogger(__name__)

# guest_linux/guest_windows are each built for exactly one OS - running the
# wrong one against a machine wouldn't corrupt anything (Run Command would
# just fail and collection.py already turns that into a harmless
# collection_gaps note), but it wastes an API call and a Run Command
# invocation on every single machine, every single run. Skip it instead.
_OS_SPECIFIC_SOURCES: dict[Source, OSFamily] = {
    Source.GUEST_LINUX: OSFamily.LINUX,
    Source.GUEST_WINDOWS: OSFamily.WINDOWS,
}


def _applies_to(source: Source, machine: MachineIdentity) -> bool:
    required_os = _OS_SPECIFIC_SOURCES.get(source)
    return required_os is None or machine.os_family == required_os


def collect_one_machine(
    run_id: str,
    machine: MachineIdentity,
    collectors: dict[Source, Collector],
    window_start: datetime,
    window_end: datetime,
) -> EvidenceBundle:
    """One machine's full evidence collection across every applicable
    collector, merged into its EvidenceBundle - the actual unit of work
    `collect_all`'s ThreadPoolExecutor fans out below. Extracted to a
    top-level function (it used to be a closure inside `collect_all`) so
    the serverless Durable Functions port (`culprit/serverless/`) can fan
    this exact same unit of work out as one activity per machine, instead
    of duplicating this logic - the whole point of that port is reusing
    this module unchanged, not rewriting it."""
    request = CollectionRequest(machine=machine, window_start=window_start, window_end=window_end, run_id=run_id)
    results = {}
    for source, collector in collectors.items():
        if not _applies_to(source, machine):
            continue
        try:
            results[source] = collector.collect(request)
        except Exception as exc:  # noqa: BLE001 - one collector's crash must not sink the machine
            log.exception("Collector %s failed for %s", source, machine.vm_id)
            results[source] = CollectionResult(events=[], error=str(exc))
    return merge_bundle(run_id, machine, results, collection_started_at=window_start)


def collect_all(
    run_id: str,
    machines: list[MachineIdentity],
    collectors: dict[Source, Collector],
    window_start: datetime,
    window_end: datetime,
    max_workers: int = 8,
) -> list[EvidenceBundle]:
    # Found live 2026-12-20, from real internal team feedback that guest
    # evidence is "not available/accessible most of the time": guest_linux.py/
    # guest_windows.py's own comment records that Azure VM Run Command's
    # one-execution-per-VM limit makes a conflict (409) fire on effectively
    # every machine a fleet scan touches - already mitigated there with a
    # bounded 15s-interval retry, which this fan-out's own concurrency must
    # not work against. `discover_failed_machines` already de-dupes vm_ids
    # (Resource Graph's own `distinct vmId`), so this should never actually
    # fire in practice - a defensive, cheap guard against the one concrete,
    # provable way THIS function could race Run Command against itself on
    # one VM: two entries in `machines` sharing a vm_id (a caller mistake,
    # or a future discovery change that stops de-duping). Preserves input
    # order for the first occurrence of each vm_id, drops the rest.
    #
    # This does NOT address every real cause of that 409 - in particular,
    # two overlapping pipeline RUNS (a scheduled and an ad hoc trigger
    # close together, or two runs on different processes in the serverless
    # deployment) can still race the same VM's Run Command from outside
    # this one function entirely; a true fix for that needs a distributed
    # lock or a scheduling change, a real infrastructure decision this
    # change does not make on its own.
    seen_vm_ids: set[str] = set()
    deduped_machines: list[MachineIdentity] = []
    for machine in machines:
        if machine.vm_id in seen_vm_ids:
            log.warning("collect_all: dropping duplicate vm_id %s from this run's machine list", machine.vm_id)
            continue
        seen_vm_ids.add(machine.vm_id)
        deduped_machines.append(machine)
    machines = deduped_machines

    bundles: list[EvidenceBundle] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(collect_one_machine, run_id, m, collectors, window_start, window_end): m for m in machines
        }
        for future in as_completed(futures):
            bundles.append(future.result())
    return bundles


def recollect_targeted(
    run_id: str,
    machine: MachineIdentity,
    missing_evidence: list[str],
    collectors: dict[Source, Collector],
    window_start: datetime,
    window_end: datetime,
) -> dict[Source, CollectionResult]:
    """The re-dispatch path: when the RCA agent names specific
    `missing_evidence`, fetch exactly that rather than re-running every
    collector from scratch (proposal Section 4: "two targeted passes beat
    one speculative one").

    Returns the full per-source CollectionResult dict (every applicable
    collector re-runs fully - `request.only` only ever changes the guest
    collectors' Run Command timeout, it doesn't narrow which sections they
    fetch), not just a flattened events list - normalize.py::
    merge_recollection() needs the whole shape (checks_performed/
    checks_unavailable/checks_finding_counts/patch_extension_status/error),
    not only events, to correctly update what actually gets persisted.
    Found 2026-10-19: a bare events list is exactly what let this pass's
    real findings silently never reach save_machine_outcomes() - see
    merge_recollection()'s own docstring for the full story."""
    request = CollectionRequest(
        machine=machine, window_start=window_start, window_end=window_end, run_id=run_id, only=missing_evidence
    )
    results: dict[Source, CollectionResult] = {}
    for source, collector in collectors.items():
        if not _applies_to(source, machine):
            continue
        try:
            results[source] = collector.collect(request)
        except Exception as exc:  # noqa: BLE001
            log.exception("Targeted recollection failed for %s / %s", machine.vm_id, source)
            results[source] = CollectionResult(events=[], error=str(exc))
    return results
