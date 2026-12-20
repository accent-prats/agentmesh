"""The deep RCA agent (proposal Section 7): Claude reasoning over the
ambiguous tail the rule engine couldn't settle.

Design choices that map directly to the proposal's "hard constraint":

  - Output is schema-enforced via a strict tool definition
    (`submit_rca_finding`, `strict: true`), not requested via prompt alone.
    `additionalProperties: false` + `required` means a structurally
    incomplete answer is rejected by the API itself before it reaches us.
  - Every `evidence_refs` entry must be non-empty (enforced again at the
    Pydantic layer in culprit/models/rca.py) - "no citation, no claim".
  - `missing_evidence` is a first-class field, not an afterthought: a
    non-empty list is a request the orchestrator acts on by re-dispatching
    collectors for exactly those signals (see culprit/pipeline/orchestrator.py),
    rather than the agent silently guessing.

Uses `claude-opus-5` by default - this is the one call in the pipeline
that's actually hard (reading a messy log in context, correlating a
Datadog metric with an Activity Log entry, and reasoning about what that
implies), so it's exactly the kind of task worth the frontier model,
per the proposal's "rules first, model for the tail" design.
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Protocol

from pydantic import ValidationError

from culprit.models.cluster import Cluster
from culprit.models.evidence import EvidenceBundle, Source
from culprit.models.rca import RCAResult, ResultOrigin, format_unverifiable_reason
from culprit.models.taxonomy import CauseFamily

log = logging.getLogger(__name__)


def _safe_exc_summary(exc: BaseException) -> str:
    """A short, provably-secret-free description of an exception for a log
    line - just the exception class, plus an HTTP status code when one is
    actually available. Deliberately never `str(exc)`: found in review
    2026-10-16 that `httpx.HTTPStatusError`'s own string representation
    embeds the full request URL - which for a Gemini-backed client
    (shared/src/llm/gemini.py) carries the real API key in its query
    string, re-leaking exactly the secret the adapter's own logging was
    reviewed and fixed to redact, just via the exception message instead
    of a log argument. `self.client` here can be any provider's adapter
    (or the raw Anthropic SDK), so this stays conservative regardless of
    which one actually raised."""
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status is not None:
        return f"{type(exc).__name__}(status={status})"
    return type(exc).__name__


DEFAULT_MODEL = "claude-opus-5"

_TOOL_NAME = "submit_rca_finding"

_RCA_TOOL_SCHEMA: dict[str, Any] = {
    "name": _TOOL_NAME,
    "description": (
        "Submit the root-cause finding for this cluster of failed patch deployments. "
        "Call this exactly once, after you have reasoned through the evidence timeline."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "cause_family": {"type": "string", "enum": [f.value for f in CauseFamily]},
            "title": {"type": "string", "description": "One-line summary of the root cause"},
            "causal_chain": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "properties": {
                        "order": {"type": "integer"},
                        "statement": {"type": "string"},
                        "evidence_refs": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string"},
                            "description": "raw_ref values copied verbatim from the evidence timeline",
                        },
                    },
                    "required": ["order", "statement", "evidence_refs"],
                    "additionalProperties": False,
                },
            },
            "ruled_out": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "candidate": {"type": "string"},
                        "reason": {"type": "string"},
                        "evidence_refs": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "raw_ref values supporting why this was ruled out - empty array if none apply",
                        },
                    },
                    # Found 2026-10-18 from a real production 400: OpenAI's
                    # strict function-calling mode rejects any object schema
                    # whose `required` doesn't list every key in
                    # `properties` - "optional" here is expressed by the
                    # model supplying an empty array, not by omitting the
                    # key from `required` (models/rca.py::RuledOutCause's
                    # own `evidence_refs` already defaults to `[]`, so this
                    # doesn't change how an empty value is handled downstream).
                    "required": ["candidate", "reason", "evidence_refs"],
                    "additionalProperties": False,
                },
            },
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "missing_evidence": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Specific additional signals that would raise confidence, e.g. "
                "'Datadog disk metric for the 14 days before the window' - empty if none needed",
            },
            "immediate_fix_steps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "order": {"type": "integer"},
                        "instruction": {"type": "string"},
                        "expected_result": {
                            "type": "string",
                            "description": "What should be true after this step succeeds - empty string if not yet known",
                        },
                    },
                    # Same fix, same reason as "ruled_out" above - strict
                    # mode requires every property in `required`.
                    # models/rca.py::RemediationStep's own `expected_result`
                    # already defaults to "".
                    "required": ["order", "instruction", "expected_result"],
                    "additionalProperties": False,
                },
            },
            "immediate_risk": {"type": "string", "enum": ["low", "medium", "high"]},
            "immediate_scope": {"type": "string", "enum": ["per_machine", "fleet_wide"]},
            "preventive_fix": {"type": "string"},
            "preventive_risk": {"type": "string", "enum": ["low", "medium", "high"]},
            "rollback": {"type": "string"},
            "phase2_candidate": {"type": "boolean"},
            "phase2_rationale": {"type": "string"},
            "cluster_is_uniform": {
                "type": "boolean",
                "description": "False if, after reviewing every machine's own evidence (not just "
                "the representative's), this cluster actually contains more than one distinct "
                "root cause. True for a single-machine cluster, or when every machine shown "
                "genuinely shares the same cause - the common case this deterministic fingerprint "
                "clustering is designed for.",
            },
            "non_uniform_note": {
                "type": "string",
                "description": "Required when cluster_is_uniform is false: which machine(s), by "
                "name, differ and what in their own evidence shows it. Empty string when "
                "cluster_is_uniform is true.",
            },
        },
        "required": [
            "cause_family", "title", "causal_chain", "ruled_out", "confidence",
            "missing_evidence", "immediate_fix_steps", "immediate_risk",
            "immediate_scope", "preventive_fix", "preventive_risk",
            "rollback", "phase2_candidate", "phase2_rationale",
            "cluster_is_uniform", "non_uniform_note",
        ],
        "additionalProperties": False,
    },
    "strict": True,
}

# Found live 2026-12-20, from real internal team feedback on an actual
# sent RCA: a cluster of 3 machines that failed for 3 unrelated reasons
# (one transient, one a VM-agent/extension issue, one a specific-KB issue)
# got one generic shared finding, because deep RCA only ever reasoned
# about a single "representative" machine's evidence - the proposal's own
# cost-saving design ("expensive reasoning runs once per Fingerprint, not
# once per failed machine", models/cluster.py's own docstring), taken
# further than it should have been: the other members' evidence never
# reached the model at all, so it structurally could not have noticed
# they differed even if it wanted to. This constant bounds how many
# members get their FULL timeline rendered in the prompt (members beyond
# it get one condensed summary line each) - keeps the common case (a
# large, genuinely uniform cluster) cheap, while still giving the model
# enough to actually judge uniformity for the cases that matter.
_MAX_MEMBERS_WITH_FULL_EVIDENCE = 5


class AnthropicClientLike(Protocol):
    """The minimal surface this module depends on - narrow on purpose so a
    test double only has to implement `messages.create(**kwargs) -> response`
    where `response` exposes `.content` (list of blocks with `.type`,
    and `.input`/`.name` for tool_use blocks) and `.stop_reason`."""

    messages: Any


def _build_system_prompt() -> str:
    return (
        "You are Culprit's deep root-cause-analysis agent for Azure Update Manager patch "
        "failures. You are given the full evidence timeline for one cluster of machines that "
        "failed a patch deployment for what a deterministic fingerprint says is the same reason, "
        "plus a note on which deterministic rules almost fired but didn't (and why), plus "
        "retrieved reference material (vendor documentation and this organization's own "
        "previously-resolved incidents).\n\n"
        "Hard rules:\n"
        "1. Every statement in your causal chain MUST cite at least one evidence_refs value "
        "copied verbatim from the timeline you were given. Never invent a raw_ref.\n"
        "2. If the evidence is insufficient to reach a confident conclusion, say so: set a low "
        "confidence and populate missing_evidence with exactly what you would need. Do not "
        "produce a plausible-sounding guess to fill the gap - a low-confidence 'I don't know yet, "
        "fetch me X' is the correct and expected answer in that case.\n"
        "3. Explicitly state what you ruled out and why - not just what you concluded.\n"
        "4. Separate the immediate fix (what makes this machine compliant now) from the "
        "preventive fix (what stops this cause recurring next cycle) - conflating them is how a "
        "cause comes back next month while everyone believes it was fixed.\n"
        "5. Only mark phase2_candidate true if the immediate fix is mechanical, bounded, "
        "verifiable, and has a clear rollback - reboots, network changes, and anything needing "
        "judgment about running workloads should be false.\n"
        "6. When you are shown more than one machine's evidence, check whether they genuinely "
        "share this cause before answering. A shared, generic-sounding control-plane error code "
        "(e.g. a repository/source-unreachable code) does NOT by itself prove every machine has "
        "the same underlying problem - look for each machine's own guest-level evidence (agent/"
        "extension status, specific error details, preconditions) before concluding they match. "
        "If one or more machines' own evidence tells a different story, set cluster_is_uniform "
        "to false and name which machine(s) differ in non_uniform_note - do not force one answer "
        "onto machines whose evidence disagrees with it. Set cluster_is_uniform true (and leave "
        "non_uniform_note empty) for a single-machine cluster or when every machine shown "
        "genuinely does share this cause.\n"
        "7. Do not conclude a network- or repository-reachability root cause from a control-plane "
        "error code alone. Require guest-level corroboration (a DNS/connectivity check, a "
        "WSUS/repo-reachability precondition, or equivalent) before naming network/repository as "
        "the cause - if that corroboration is missing, say so via missing_evidence and keep "
        "confidence low rather than inferring a network problem from the error code's name.\n\n"
        "Call the submit_rca_finding tool exactly once with your complete finding."
    )


def _render_machine_evidence(bundle: EvidenceBundle, *, heading: str) -> list[str]:
    """The full per-machine evidence block - identical shape to what the
    representative has always gotten, just reusable for additional
    cluster members too (see `_build_user_prompt`)."""
    parts = [
        heading,
        f"Patch outcome: status={bundle.outcome.status} error_code={bundle.outcome.error_code}",
        f"Evidence sources attempted: {', '.join(s.value for s in bundle.sources_attempted) or '(none)'} "
        f"| succeeded: {', '.join(s.value for s in bundle.sources_succeeded) or '(none)'}",
        "",
        "EVIDENCE TIMELINE (each line ends with its raw_ref - cite these exactly):",
        bundle.timeline_sorted() and bundle.render_timeline_text() or "(no timeline events collected)",
    ]
    if bundle.collection_gaps:
        parts += ["", "COLLECTION GAPS (evidence that could not be gathered):", *[f"- {g}" for g in bundle.collection_gaps]]
    if bundle.checks_performed:
        # Found 2026-10-19: most guest-level parsers are anomaly-gated (no
        # finding = no timeline event), so a check that ran and found
        # nothing healthy looked identical to one never attempted at all -
        # a real RCA listed "check subscription-manager status" as a
        # missing_evidence gap even though that check runs unconditionally
        # every scan and found nothing wrong. Telling the model explicitly
        # what was already checked (even when silent) stops it from citing
        # an already-checked, healthy item as a gap, and from treating
        # silence on a topic as grounds to guess from general knowledge
        # rather than say so honestly.
        parts += [
            "",
            "CHECKS PERFORMED WITH NO ISSUES FOUND (already checked this run - do not list these "
            "under missing_evidence, and do not treat their silence as grounds to guess a cause):",
            *[f"- {c}" for c in bundle.checks_performed],
        ]
    return parts


def _render_machine_summary_line(bundle: EvidenceBundle) -> str:
    """A condensed one-liner for a cluster member beyond
    `_MAX_MEMBERS_WITH_FULL_EVIDENCE` - full evidence for every member in a
    large, genuinely-uniform cluster would be expensive for no benefit, but
    the model should still see that these machines exist and what Azure's
    own outcome said about each, rather than being silently unaware of
    them."""
    ext = next(iter(sorted({f.get("status") for f in bundle.patch_extension_status if f.get("status")})), None)
    ext_note = f", extension_status={ext}" if ext else ""
    return (
        f"- {bundle.machine.vm_name}: status={bundle.outcome.status} "
        f"error_code={bundle.outcome.error_code}{ext_note}"
    )


def _build_user_prompt(
    cluster: Cluster,
    representative: EvidenceBundle,
    near_misses: list[str],
    retrieval_context: str,
    members: list[EvidenceBundle] | None = None,
) -> str:
    all_members = members if members else [representative]

    parts = [
        f"CLUSTER: {cluster.cluster_id} ({cluster.size} machine(s), fingerprint key {cluster.cluster_key})",
        *_render_machine_evidence(
            representative,
            heading=f"Representative machine: {representative.machine.vm_name} ({representative.machine.os_family.value})",
        ),
    ]

    # Found live 2026-12-20: a 3-machine cluster whose members had 3
    # unrelated real root causes got one shared, generic finding - deep RCA
    # only ever saw the representative's own evidence, so it structurally
    # had no way to notice the other two machines told a different story.
    # Showing every member's own evidence (up to the cap) lets the model
    # actually judge whether the deterministic fingerprint's "same cause"
    # verdict holds - see cluster_is_uniform/non_uniform_note on the tool
    # schema, and system-prompt rule 6.
    other_members = [b for b in all_members if b.machine.vm_id != representative.machine.vm_id]
    if other_members:
        full_evidence, condensed = (
            other_members[: _MAX_MEMBERS_WITH_FULL_EVIDENCE - 1],
            other_members[_MAX_MEMBERS_WITH_FULL_EVIDENCE - 1:],
        )
        parts += [
            "",
            f"OTHER MACHINES IN THIS CLUSTER ({len(other_members)} total) - the deterministic "
            "fingerprint groups these with the representative above as the same failure; your "
            "job is to confirm or refute that using each one's own evidence, not assume it:",
        ]
        for bundle in full_evidence:
            parts += ["", *_render_machine_evidence(bundle, heading=f"Machine: {bundle.machine.vm_name} ({bundle.machine.os_family.value})")]
        if condensed:
            parts += [
                "",
                f"{len(condensed)} further machine(s) in this cluster (full evidence omitted here for "
                "brevity - condensed summary only; treat their presence as weak evidence toward "
                "uniformity, not proof of it):",
                *[_render_machine_summary_line(b) for b in condensed],
            ]

    if near_misses:
        parts += ["", "RULES THAT ALMOST FIRED (and why they abstained):", *[f"- {n}" for n in near_misses]]
    if retrieval_context:
        parts += ["", "RETRIEVED REFERENCE MATERIAL:", retrieval_context]
    return "\n".join(parts)


class DeepRCAAgent:
    def __init__(self, client: AnthropicClientLike | None = None, model: str = DEFAULT_MODEL):
        if client is None:
            import anthropic

            client = anthropic.Anthropic()
        self.client = client
        self.model = model

    def diagnose(
        self,
        cluster: Cluster,
        representative: EvidenceBundle,
        near_misses: list[str] | None = None,
        retrieval_context: str = "",
        members: list[EvidenceBundle] | None = None,
    ) -> RCAResult:
        """`members` is every cluster member's own EvidenceBundle (the
        representative's own bundle first, see pipeline/orchestrator.py's
        call site) - optional and defaulting to just `[representative]` so
        every existing single-bundle caller (most of this module's own test
        suite, and any older caller) behaves exactly as before. Passing the
        full list is what lets the model actually judge cluster_is_uniform
        instead of only ever seeing one machine - see _build_user_prompt's
        own docstring comment for why."""
        all_members = members if members else [representative]
        system = _build_system_prompt()
        user_prompt = _build_user_prompt(cluster, representative, near_misses or [], retrieval_context, all_members)

        # Found 2026-10-16, tracing a real production timeout: this call
        # had no logging of its own at all - once it was confirmed to be
        # the thing actually hanging/failing (via its own exception's
        # traceback), there was still no way to tell from logs alone
        # which cluster/machine a given slow or failed call belonged to,
        # or how long it ran before failing. prompt_chars is a cheap
        # proxy for "is this cluster's evidence unusually large" without
        # logging the prompt content itself.
        log.info(
            "RCA diagnose starting: cluster=%s machine=%s model=%s prompt_chars=%d",
            cluster.cluster_id, representative.machine.vm_name, self.model, len(user_prompt),
        )
        started = time.monotonic()
        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=8000,
                thinking={"type": "adaptive"},
                system=system,
                tools=[_RCA_TOOL_SCHEMA],
                messages=[{"role": "user", "content": user_prompt}],
            )
        except Exception as exc:
            log.warning(
                "RCA diagnose call failed: cluster=%s machine=%s after %.1fs (%s)",
                cluster.cluster_id, representative.machine.vm_name, time.monotonic() - started, _safe_exc_summary(exc),
            )
            raise
        log.info(
            "RCA diagnose call returned: cluster=%s machine=%s after %.1fs",
            cluster.cluster_id, representative.machine.vm_name, time.monotonic() - started,
        )

        tool_call = next((b for b in response.content if getattr(b, "type", None) == "tool_use" and getattr(b, "name", None) == _TOOL_NAME), None)
        if tool_call is None:
            return _unresolved_result(cluster, reason=format_unverifiable_reason(
                "The analysis assistant didn't return a structured finding for this cluster.",
                "Model did not call submit_rca_finding",
            ))

        raw_input = tool_call.input
        if isinstance(raw_input, str):  # defensive: some transports hand back a JSON string
            try:
                raw_input = json.loads(raw_input)
            except json.JSONDecodeError as exc:
                return _unresolved_result(cluster, reason=format_unverifiable_reason(
                    "The analysis assistant's response couldn't be read.",
                    f"Tool input was not valid JSON: {exc}",
                ))

        try:
            result = _to_rca_result(cluster.cluster_id, raw_input)
        except ValidationError as exc:
            log.warning("RCA result failed schema validation for cluster %s: %s", cluster.cluster_id, exc)
            return _unresolved_result(cluster, reason=format_unverifiable_reason(
                "The analysis assistant's response didn't match the expected format.",
                f"Model output failed validation: {exc}",
            ))

        # Found in review 2026-09-27: the Pydantic validator on CausalStep
        # only checks evidence_refs is non-empty, never that a ref actually
        # exists in the bundle the model was given - a hallucinated but
        # well-formed raw_ref passed cleanly. Cross-check it here instead.
        bad_refs = _fabricated_refs(result, all_members)
        if bad_refs:
            log.warning(
                "RCA result for cluster %s cited evidence_refs absent from the collected timeline: %s",
                cluster.cluster_id, bad_refs,
            )
            # Found 2026-10-18 from a real user complaint: showing the raw
            # fabricated ref (e.g. "vendor_doc") under a "what the RCA
            # agent said it would need for more confidence" heading is
            # both wrong (nothing is missing - the model's answer was
            # discarded) and meaningless to a non-technical reader. See
            # format_unverifiable_reason's own comment in models/rca.py.
            return _unresolved_result(cluster, reason=format_unverifiable_reason(
                "The analysis assistant proposed an explanation but cited evidence that doesn't "
                "actually exist in what was collected for this machine, so the result was discarded "
                "rather than shown as a confirmed finding.",
                f"Fabricated evidence_refs: {bad_refs}",
            ))

        return _calibrate_confidence(result, all_members)


def _to_rca_result(cluster_id: str, data: dict[str, Any]) -> RCAResult:
    from culprit.models.rca import CausalStep, RemediationPlaybook, RemediationStep, RiskLevel, RuledOutCause

    return RCAResult(
        cluster_id=cluster_id,
        origin=ResultOrigin.DEEP_RCA,
        cause_family=CauseFamily(data["cause_family"]),
        title=data["title"],
        causal_chain=[CausalStep(**step) for step in data["causal_chain"]],
        ruled_out=[RuledOutCause(**r) for r in data.get("ruled_out", [])],
        confidence=data["confidence"],
        missing_evidence=data.get("missing_evidence", []),
        cluster_is_uniform=data.get("cluster_is_uniform", True),
        non_uniform_note=data.get("non_uniform_note", ""),
        remediation=RemediationPlaybook(
            immediate_fix=[RemediationStep(**s) for s in data.get("immediate_fix_steps", [])],
            immediate_risk=RiskLevel(data.get("immediate_risk", "low")),
            immediate_scope=data.get("immediate_scope", "per_machine"),
            preventive_fix=data.get("preventive_fix", ""),
            preventive_risk=RiskLevel(data.get("preventive_risk", "medium")),
            rollback=data.get("rollback", ""),
            phase2_candidate=data.get("phase2_candidate", False),
            phase2_rationale=data.get("phase2_rationale", ""),
        ),
    )


# Found 2026-10-19 from a real user complaint: a cluster with only 2
# generic Azure control-plane facts and a hedged causal-chain statement
# ("suggesting an underlying issue with the system state or entitlement")
# was labeled HIGH CONFIDENCE - a cited-but-real evidence_ref (so it passes
# _fabricated_refs cleanly) doesn't mean the CONCLUSION drawn from it is
# well-supported. The model's own `confidence` field is never independently
# checked anywhere - it's taken at face value. Two deterministic, auditable
# signals (not a prompt instruction the model can ignore) cap it down to
# _LOW_CONFIDENCE_CEILING when either fires: (1) every cited evidence_ref
# traces back to a single Source - no guest-level or secondary
# corroboration behind a deep_rca conclusion; (2) any causal_chain
# statement uses hedging language ("suggesting"/"may indicate"/etc.) - the
# model's own wording admitting it's inferring, not reading a fact off the
# evidence. Deliberately only ever lowers confidence, never raises it, and
# only applies to deep_rca results - a rule_engine match is a deterministic
# pattern hit, not a model's self-reported number, so this doesn't apply.
_LOW_CONFIDENCE_CEILING = 0.6

_HEDGE_PHRASES = (
    "suggest", "may indicate", "could indicate", "implying", "implies",
    "possibly", "potentially", "might be", "could be", "appears to",
    "seems to", "likely due to", "may be", "it's possible",
)

# Found by review 2026-10-19: a plain `phrase in text` substring check
# matches a hedge phrase *inside* an unrelated word too - e.g. "appears to"
# is a literal substring of "disappears to", so a perfectly factual
# statement like "free disk space disappears to zero after each upgrade"
# would spuriously trip the hedging signal. A leading `\b` on each phrase
# prevents that while still matching the phrase wherever it genuinely
# starts a word. "suggest" deliberately gets no trailing `\b` - it's a
# stem meant to also catch "suggesting"/"suggests"/"suggested" (the
# original, intentional substring behavior for this one entry only); every
# other phrase is a complete word/phrase, so it gets a trailing `\b` too to
# avoid matching into a longer, unrelated word.
_HEDGE_PATTERN = re.compile(
    "|".join(
        rf"\b{re.escape(phrase)}" + ("" if phrase == "suggest" else r"\b")
        for phrase in _HEDGE_PHRASES
    ),
    re.IGNORECASE,
)


_GUEST_SOURCES = frozenset({Source.GUEST_LINUX, Source.GUEST_WINDOWS})

# A control-plane error code's own name (e.g. a WUA "source unreachable"
# code) describes what Azure's patch extension reported, not a confirmed
# network/repository problem - found live 2026-12-20 from a real cluster
# titled "Update source unreachable" that turned out, per the reviewing
# engineer's own investigation, to not be a network issue on any of its 3
# machines. These are the families a network/repository verdict belongs
# to; see _calibrate_confidence's own corroboration check below.
_NETWORK_OR_REPOSITORY_CAUSE_FAMILIES = frozenset({CauseFamily.NETWORK_PATH})


def _cited_sources(result: RCAResult, bundles: list[EvidenceBundle]) -> set[Source]:
    ref_to_source = {e.raw_ref: e.source for bundle in bundles for e in bundle.timeline}
    sources: set[Source] = set()
    for step in result.causal_chain:
        for ref in step.evidence_refs:
            source = ref_to_source.get(ref)
            if source is not None:
                sources.add(source)
    return sources


def _uses_hedging_language(result: RCAResult) -> bool:
    text = " ".join(step.statement for step in result.causal_chain)
    return bool(_HEDGE_PATTERN.search(text))


def _calibrate_confidence(result: RCAResult, bundles: list[EvidenceBundle]) -> RCAResult:
    """Caps an over-confident deep_rca result - see the module-level
    comment above _LOW_CONFIDENCE_CEILING for why this exists and what it
    checks. A no-op for anything already at or below the ceiling, for a
    result with an empty causal_chain (already heading toward UNRESOLVED,
    nothing to calibrate), or for a non-deep_rca origin."""
    if result.origin != ResultOrigin.DEEP_RCA or not result.causal_chain:
        return result
    if result.confidence <= _LOW_CONFIDENCE_CEILING:
        return result

    sources = _cited_sources(result, bundles)
    low_diversity = len(sources) <= 1
    hedging = _uses_hedging_language(result)
    # Found live 2026-12-20, from the same real cluster above: a
    # network/repository verdict backed only by Azure's own control-plane
    # error code (no guest-level DNS/connectivity corroboration at all) is
    # exactly as unverified as a single-source citation in general, but
    # deserves its own named check - system-prompt rule 7 asks the model
    # not to do this, but a prompt instruction is not an enforced
    # guarantee, so this is the deterministic backstop.
    network_claim_uncorroborated = (
        result.cause_family in _NETWORK_OR_REPOSITORY_CAUSE_FAMILIES and not (sources & _GUEST_SOURCES)
    )
    if not (low_diversity or hedging or network_claim_uncorroborated):
        return result

    reasons = []
    if low_diversity:
        reasons.append(f"only {len(sources)} evidence source(s) ({', '.join(s.value for s in sources) or 'none'}) back the causal chain")
    if hedging:
        reasons.append("the causal chain's own wording hedges ('suggesting'/'may indicate'/etc.) rather than stating a fact")
    if network_claim_uncorroborated:
        reasons.append(f"a {result.cause_family.value} cause has no guest-level (DNS/connectivity) corroboration, only the control-plane error code")
    log.info(
        "RCA confidence capped for cluster %s: %.2f -> %.2f (%s)",
        result.cluster_id, result.confidence, _LOW_CONFIDENCE_CEILING, "; ".join(reasons),
    )
    return result.model_copy(update={"confidence": min(result.confidence, _LOW_CONFIDENCE_CEILING)})


def _fabricated_refs(result: RCAResult, bundles: list[EvidenceBundle]) -> list[str]:
    """Every evidence_ref the model cited that isn't a real raw_ref in any
    of the bundles it was given - see the diagnose() call site for why this
    check exists on top of the Pydantic non-empty validation."""
    valid_refs = {e.raw_ref for bundle in bundles for e in bundle.timeline}
    return [ref for step in result.causal_chain for ref in step.evidence_refs if ref not in valid_refs]


def _unresolved_result(cluster: Cluster, reason: str) -> RCAResult:
    return RCAResult(
        cluster_id=cluster.cluster_id,
        origin=ResultOrigin.DEEP_RCA,
        cause_family=CauseFamily.UNRESOLVED,
        title="Insufficient evidence for a confident root cause",
        causal_chain=[],
        confidence=0.0,
        missing_evidence=[reason],
    )
