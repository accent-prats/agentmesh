"""The durable pipeline runner (proposal Section 4 & 13).

Given a PatchRun and the EvidenceBundles already collected for its failed
machines, this drives: cluster -> rule engine -> (deep RCA for whatever the
rules didn't settle, with one targeted re-collection pass if the agent asks
for more evidence) -> advisor -> persist -> fleet report.

Every stage is checkpointed to the database (culprit/db) as it completes,
so a crash mid-cycle resumes from the last completed stage rather than
re-running collection from scratch - "durable" in the sense the proposal
means it, without pulling in a separate workflow engine.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from sqlalchemy.orm import sessionmaker

from culprit.collectors.base import CollectionResult
from culprit.db import repository
from culprit.db.models import RunStage
from culprit.models.cluster import Cluster
from culprit.models.evidence import EvidenceBundle, Source
from culprit.models.patch_run import PatchRun
from culprit.models.rca import RCAResult
from culprit.pipeline.advisor import RecurrenceInfo, advise
from culprit.pipeline.fingerprint import cluster_run
from culprit.pipeline.normalize import merge_recollection
from culprit.pipeline.rca_agent import DeepRCAAgent
from culprit.pipeline.rules import evaluate_rules
from culprit.retrieval.store import RetrievalStore

log = logging.getLogger(__name__)

# (bundle, missing_evidence) -> {source: CollectionResult} - every applicable
# collector's full, fresh result for this one targeted recollection pass,
# not just a flattened events list (see pipeline/collection.py::
# recollect_targeted's own docstring for why the full shape matters).
RecollectFn = Callable[[EvidenceBundle, list[str]], dict[Source, CollectionResult]]


@dataclass
class DiagnosedCluster:
    cluster: Cluster
    result: RCAResult
    recurrence: RecurrenceInfo


@dataclass
class PipelineOutput:
    run: PatchRun
    diagnosed: list[DiagnosedCluster]


class Pipeline:
    def __init__(
        self,
        session_factory: sessionmaker,
        rca_agent: DeepRCAAgent | None = None,
        retrieval_store: RetrievalStore | None = None,
        recollect_fn: RecollectFn | None = None,
    ):
        self.session_factory = session_factory
        self.rca_agent = rca_agent
        self.retrieval_store = retrieval_store
        self.recollect_fn = recollect_fn

    def run(self, patch_run: PatchRun, failed_bundles: list[EvidenceBundle]) -> PipelineOutput:
        try:
            with self.session_factory() as session:
                repository.save_run(session, patch_run, stage=RunStage.STARTED)

                initial_clusters = cluster_run(patch_run.run_id, failed_bundles)
                # Saved up front, before any diagnosis is attempted - found
                # in review 2026-09-27 (RunStage.FAILED's own fix): a crash
                # partway through diagnosis must not lose the clustering
                # work that already completed, so every initially-computed
                # cluster is persisted here regardless of which one (if
                # any) diagnosis later crashes on. A cluster later split
                # out by the non-uniform-cluster path below is saved again
                # (an idempotent upsert, see save_cluster) right before its
                # own diagnosis, same protection extended to it.
                for cluster in initial_clusters:
                    repository.save_cluster(session, cluster)
                repository.update_run_stage(session, patch_run.run_id, RunStage.CLUSTERED)

                bundle_by_vm = {b.machine.vm_id: b for b in failed_bundles}
                history = repository.historical_cluster_keys(session, patch_run.run_id)

                diagnosed: list[DiagnosedCluster] = []
                # A plain work queue, not a single up-front pass over
                # `initial_clusters` - found live 2026-12-20, from real
                # internal team feedback: a cluster whose deep RCA result
                # comes back `cluster_is_uniform=False` (its members' own
                # evidence told genuinely different stories, even though
                # they shared one deterministic fingerprint) gets force-
                # split into one singleton Cluster per member and pushed
                # back onto this same queue for its own focused
                # re-diagnosis, rather than ever emitting one shared,
                # generic finding across machines that don't actually
                # agree. A singleton can never split further (guarded
                # below), so this always terminates, bounded by the total
                # number of failed machines in the run - the same bound an
                # ungated "always diagnose every machine separately"
                # design would always pay, just only actually paid when a
                # cluster turns out to need it.
                pending: list[Cluster] = list(initial_clusters)
                while pending:
                    cluster = pending.pop(0)
                    repository.save_cluster(session, cluster)
                    members_bundles = [bundle_by_vm[m.vm_id] for m in cluster.members]

                    result, members_bundles = self._diagnose_one(cluster, members_bundles)
                    for bundle in members_bundles:
                        bundle_by_vm[bundle.machine.vm_id] = bundle

                    if not result.cluster_is_uniform and cluster.size > 1:
                        log.info(
                            "Cluster %s flagged non-uniform by deep RCA (%s) - splitting into "
                            "%d singleton clusters for individual re-diagnosis",
                            cluster.cluster_id, result.non_uniform_note, cluster.size,
                        )
                        for bundle in members_bundles:
                            pending.extend(cluster_run(patch_run.run_id, [bundle]))
                        continue

                    result, recurrence = advise(result, cluster.cluster_key, history)
                    repository.save_rca_result(session, result, consecutive_cycles=recurrence.consecutive_cycles)
                    repository.save_machine_outcomes(session, patch_run.run_id, cluster.cluster_key, members_bundles)
                    diagnosed.append(DiagnosedCluster(cluster=cluster, result=result, recurrence=recurrence))

                repository.update_run_stage(session, patch_run.run_id, RunStage.DIAGNOSED)
                repository.update_run_stage(
                    session,
                    patch_run.run_id,
                    RunStage.COMPLETE,
                    ended_at=datetime.now(patch_run.started_at.tzinfo),
                    failed_machines=len(failed_bundles),
                )
        except Exception:
            # Found in review 2026-09-27: RunStage.FAILED was defined but
            # never actually set anywhere - a crash partway through (a
            # rate-limited/erroring Claude call, a DB error, an exception
            # surfacing from recollect_fn's real Azure calls) left the run
            # stuck at CLUSTERED forever, with nothing distinguishing
            # "still running" from "died an hour ago". A fresh session,
            # since the one above may be mid a failed transaction.
            try:
                with self.session_factory() as failure_session:
                    repository.update_run_stage(failure_session, patch_run.run_id, RunStage.FAILED)
            except Exception:
                log.exception("Failed to mark run %s as FAILED after an error", patch_run.run_id)
            raise

        return PipelineOutput(run=patch_run, diagnosed=diagnosed)

    def _diagnose_one(self, cluster: Cluster, members_bundles: list[EvidenceBundle]) -> tuple[RCAResult, list[EvidenceBundle]]:
        """`members_bundles` is every one of this cluster's members' own
        EvidenceBundle, in the same order as `cluster.members` (so index 0
        is always the representative, by construction - see
        pipeline/fingerprint.py::cluster_run). Returns the RCAResult AND
        the (possibly recollection-augmented) members_bundles list - the
        caller (run()) must persist THESE returned bundles, not the ones it
        passed in, or a recollection pass's real findings never reach
        save_machine_outcomes() (found 2026-10-19 from a real production
        run - see normalize.py::merge_recollection's own docstring for the
        full story).

        Found live 2026-12-20, from real internal team feedback: deep RCA
        used to only ever see the representative's own evidence - every
        other cluster member's evidence (and therefore recollection too)
        was invisible to it, which is exactly why a 3-machine cluster with
        3 real, different causes got one shared, generic finding. Deep RCA
        (not the rule engine, which stays deterministic and cheap, exactly
        as designed) now sees every member shown in the prompt (see
        pipeline/rca_agent.py::_MAX_MEMBERS_WITH_FULL_EVIDENCE for the
        cost-bounding cap), and a recollection pass now re-dispatches for
        every one of them, not just the representative."""
        representative = members_bundles[0]
        rule_result = evaluate_rules(cluster, representative)
        if rule_result is not None:
            return rule_result, members_bundles

        if self.rca_agent is None:
            from culprit.models.rca import ResultOrigin
            from culprit.models.taxonomy import CauseFamily

            return RCAResult(
                cluster_id=cluster.cluster_id,
                origin=ResultOrigin.DEEP_RCA,
                cause_family=CauseFamily.UNRESOLVED,
                title="No deep RCA agent configured",
                causal_chain=[],
                confidence=0.0,
                missing_evidence=["Deep RCA agent not configured for this pipeline run"],
            ), members_bundles

        near_misses = _describe_near_misses(cluster, representative)
        query = f"{cluster.fingerprint.error_code_normalized} {cluster.fingerprint.failing_target} {cluster.fingerprint.os_family.value}"
        retrieval_context = self.retrieval_store.render_context(query) if self.retrieval_store else ""

        result = self.rca_agent.diagnose(cluster, representative, near_misses, retrieval_context, members=members_bundles)

        if result.missing_evidence and self.recollect_fn is not None:
            augmented: list[EvidenceBundle] = []
            anything_new = False
            for bundle in members_bundles:
                new_results = self.recollect_fn(bundle, result.missing_evidence)
                if new_results:
                    augmented.append(merge_recollection(bundle, new_results))
                    anything_new = True
                else:
                    augmented.append(bundle)
            if anything_new:
                members_bundles = augmented
                representative = members_bundles[0]
                result = self.rca_agent.diagnose(cluster, representative, near_misses, retrieval_context, members=members_bundles)

        return result, members_bundles


def _describe_near_misses(cluster: Cluster, representative: EvidenceBundle) -> list[str]:
    """Cheap re-check of each rule's precondition, described in prose, so
    the RCA agent knows what the rule engine already considered and ruled
    out - it should reason about *why* those didn't fire, not re-derive it
    from scratch."""
    from culprit.pipeline.rules import RuleContext, _has_detail_flag

    ctx = RuleContext(cluster=cluster, representative=representative)
    notes = []
    disk_flag, _ = _has_detail_flag(representative, "disk_low")
    if disk_flag:
        notes.append("disk_low precondition present but no corroborating write-failure evidence - disk-exhaustion rule abstained")
    lock_flag, _ = _has_detail_flag(representative, "lock_held")
    if lock_flag and cluster.fingerprint.error_code_normalized != "package_manager_failure":
        notes.append("lock_held precondition present but error code doesn't match - package-lock rule abstained")
    return notes
