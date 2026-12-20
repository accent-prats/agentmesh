from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from culprit.models.evidence import EvidenceBundle, MachineIdentity, OSFamily, PatchOutcome, Source, TimelineEvent
from culprit.models.rca import ResultOrigin, split_unverifiable_reason
from culprit.models.taxonomy import CauseFamily
from culprit.pipeline.fingerprint import cluster_run
from culprit.pipeline.rca_agent import _RCA_TOOL_SCHEMA, DeepRCAAgent, _TOOL_NAME


@dataclass
class FakeBlock:
    type: str
    name: str | None = None
    input: dict | None = None
    text: str | None = None


@dataclass
class FakeResponse:
    content: list[FakeBlock]
    stop_reason: str = "tool_use"


@dataclass
class FakeMessagesAPI:
    next_response: FakeResponse
    last_kwargs: dict = field(default_factory=dict)

    def create(self, **kwargs) -> FakeResponse:
        self.last_kwargs = kwargs
        return self.next_response


class FakeAnthropicClient:
    def __init__(self, response: FakeResponse):
        self.messages = FakeMessagesAPI(next_response=response)


def _bundle() -> EvidenceBundle:
    machine = MachineIdentity(
        vm_id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
        vm_name="vm-1", resource_group="rg", subscription_id="s", os_family=OSFamily.LINUX,
    )
    outcome = PatchOutcome(status="Failed", error_code="MaintenanceWindowExceeded")
    events = [
        TimelineEvent(
            ts=datetime.now(timezone.utc), source=Source.AZURE_CONTROL_PLANE, kind="patch_result",
            summary="window exceeded", detail={}, raw_ref="ref-1",
        )
    ]
    return EvidenceBundle(run_id="run-1", machine=machine, outcome=outcome, timeline=events, collection_started_at=datetime.now(timezone.utc))


def _cluster(bundle):
    return cluster_run("run-1", [bundle])[0]


_VALID_INPUT: dict[str, Any] = {
    "cause_family": "window_scheduling",
    "title": "Backlog too large for the window",
    "causal_chain": [{"order": 1, "statement": "Backlog accumulated over months", "evidence_refs": ["ref-1"]}],
    "ruled_out": [],
    "confidence": 0.7,
    "missing_evidence": [],
    "immediate_fix_steps": [{"order": 1, "instruction": "Run an extended window", "expected_result": "compliant"}],
    "immediate_risk": "low",
    "immediate_scope": "per_machine",
    "preventive_fix": "Investigate schedule drift",
    "preventive_risk": "medium",
    "rollback": "",
    "phase2_candidate": False,
    "phase2_rationale": "",
}


def test_valid_tool_call_parses_into_rca_result():
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.WINDOW_SCHEDULING
    # _bundle() has exactly one TimelineEvent (a single source,
    # AZURE_CONTROL_PLANE) - 2026-10-19's confidence-calibration fix caps a
    # deep_rca result's claimed 0.7 down to 0.6 whenever only one source
    # backs the causal chain. See test_rca_agent_confidence_calibration.py
    # for dedicated coverage of that behavior itself; this test's own
    # purpose is just confirming the rest of the result parses faithfully.
    assert result.confidence == 0.6
    assert result.causal_chain[0].evidence_refs == ["ref-1"]


def test_diagnose_logs_start_and_completion_with_cluster_and_machine_context(caplog):
    """Found 2026-10-16, tracing a real production timeout: this call had
    no logging of its own - once confirmed (via a raised exception's own
    traceback) that this was the thing actually hanging, there was still
    no way to tell which cluster/machine a given slow call belonged to."""
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    cluster = _cluster(bundle)

    with caplog.at_level("INFO"):
        agent.diagnose(cluster, bundle)

    messages = [r.message for r in caplog.records]
    assert any("RCA diagnose starting" in m and cluster.cluster_id in m and "vm-1" in m for m in messages)
    assert any("RCA diagnose call returned" in m and cluster.cluster_id in m for m in messages)


def test_diagnose_logs_a_warning_on_failure_but_still_raises_the_real_exception(caplog):
    """The most important property of this instrumentation: it must be
    purely observational. A try/except that logs and re-raises can
    accidentally swallow or replace the original exception - this pins
    that the exact same exception type/instance keeps propagating."""
    class ExplodingMessagesAPI:
        def create(self, **kwargs):
            raise TimeoutError("the gateway never responded")

    class ExplodingClient:
        messages = ExplodingMessagesAPI()

    agent = DeepRCAAgent(client=ExplodingClient())
    bundle = _bundle()
    cluster = _cluster(bundle)

    with caplog.at_level("WARNING"):
        try:
            agent.diagnose(cluster, bundle)
            raised = None
        except TimeoutError as exc:
            raised = exc

    assert raised is not None and str(raised) == "the gateway never responded"
    assert any(
        r.levelname == "WARNING" and "RCA diagnose call failed" in r.message and cluster.cluster_id in r.message
        for r in caplog.records
    )


def test_missing_tool_call_downgrades_to_unresolved():
    response = FakeResponse(content=[FakeBlock(type="text", text="I'm not sure.")])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.UNRESOLVED
    assert result.confidence == 0.0
    assert result.missing_evidence


def test_confident_result_with_empty_causal_chain_is_rejected_and_downgraded():
    """The hard constraint: a confident answer MUST cite evidence. If the
    model (hypothetically) returns confidence >= 0.5 with no causal steps,
    Pydantic validation must reject it and the agent must not propagate a
    'confident nothing' result."""
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = []
    bad_input["confidence"] = 0.8
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.UNRESOLVED
    assert "validation" in result.missing_evidence[0].lower()


def test_blank_evidence_ref_is_rejected():
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = [{"order": 1, "statement": "x", "evidence_refs": ["   "]}]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.UNRESOLVED


def test_fabricated_evidence_ref_is_rejected_even_though_well_formed():
    """Found in review 2026-09-27: the non-empty check on evidence_refs
    passes a hallucinated-but-well-formed raw_ref cleanly - 'no citation,
    no claim' was only ever a presence check, not an accuracy check. This
    is the actual cross-reference-against-the-bundle fix."""
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = [
        {"order": 1, "statement": "Plausible-sounding but invented", "evidence_refs": ["ref-that-does-not-exist"]}
    ]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()  # only ever produces raw_ref="ref-1"
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.UNRESOLVED
    assert "ref-that-does-not-exist" in result.missing_evidence[0]


def test_a_mix_of_real_and_fabricated_refs_still_gets_rejected():
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = [
        {"order": 1, "statement": "Half real, half invented", "evidence_refs": ["ref-1", "ref-fake"]}
    ]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    assert result.cause_family == CauseFamily.UNRESOLVED


# ── Every rejection path's missing_evidence entry must be in the
# "unverifiable" format (found 2026-10-18 from a real user complaint: a
# raw fabricated ref like "vendor_doc" was shown verbatim under a "what
# the RCA agent said it would need" heading) - a clean, non-technical
# summary as the user-facing headline, with the raw technical reason kept
# separately for an engineer to expand. See models/rca.py's
# format_unverifiable_reason/split_unverifiable_reason. ──────────────────

def test_missing_tool_call_produces_an_unverifiable_not_a_genuine_missing_evidence_reason():
    response = FakeResponse(content=[FakeBlock(type="text", text="I'm not sure.")])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    parsed = split_unverifiable_reason(result.missing_evidence[0])
    assert parsed is not None
    summary, detail = parsed
    assert "submit_rca_finding" not in summary  # the internal tool name never reaches the user-facing text
    assert "submit_rca_finding" in detail


def test_schema_validation_failure_produces_an_unverifiable_reason():
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = []
    bad_input["confidence"] = 0.8
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    parsed = split_unverifiable_reason(result.missing_evidence[0])
    assert parsed is not None
    summary, detail = parsed
    assert "validation" not in summary.lower()  # clean, plain-English summary
    assert "validation" in detail.lower()  # raw Pydantic error kept for an engineer


def test_fabricated_evidence_ref_produces_a_clean_summary_without_the_confusing_token():
    """The exact real-world case: the model cited a plausible-sounding but
    nonexistent evidence_ref. The user-facing summary must never contain
    that raw token (e.g. "vendor_doc") - it belongs only in the detail."""
    bad_input = dict(_VALID_INPUT)
    bad_input["causal_chain"] = [
        {"order": 1, "statement": "Plausible-sounding but invented", "evidence_refs": ["vendor_doc"]}
    ]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=bad_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()
    result = agent.diagnose(_cluster(bundle), bundle)
    parsed = split_unverifiable_reason(result.missing_evidence[0])
    assert parsed is not None
    summary, detail = parsed
    assert "vendor_doc" not in summary
    assert "vendor_doc" in detail


def test_request_includes_model_and_tool_schema():
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client, model="claude-opus-5")
    bundle = _bundle()
    agent.diagnose(_cluster(bundle), bundle, near_misses=["disk rule abstained"], retrieval_context="some vendor doc")
    kwargs = client.messages.last_kwargs
    assert kwargs["model"] == "claude-opus-5"
    assert kwargs["tools"][0]["name"] == _TOOL_NAME
    assert "disk rule abstained" in kwargs["messages"][0]["content"]
    assert "some vendor doc" in kwargs["messages"][0]["content"]


def test_prompt_surfaces_which_evidence_sources_were_attempted_and_succeeded():
    """sources_attempted/sources_succeeded (pipeline/normalize.py::
    merge_bundle) were already populated faithfully but never read
    anywhere downstream before this - found 2026-10-15 auditing why RCA
    confidence is so often low. Gives the model structured knowledge of
    what evidence universe this deployment even has (e.g. no Datadog
    configured at all) instead of leaving it to infer that from
    collection_gaps prose alone."""
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)
    bundle = _bundle().model_copy(update={
        "sources_attempted": [Source.AZURE_CONTROL_PLANE, Source.GUEST_LINUX, Source.AZURE_MONITOR],
        "sources_succeeded": [Source.AZURE_CONTROL_PLANE, Source.AZURE_MONITOR],
    })
    agent.diagnose(_cluster(bundle), bundle, near_misses=[], retrieval_context="")
    prompt = client.messages.last_kwargs["messages"][0]["content"]

    assert "Evidence sources attempted: azure_control_plane, guest_linux, azure_monitor" in prompt
    assert "succeeded: azure_control_plane, azure_monitor" in prompt
    # guest_linux was attempted but is absent from succeeded - the model
    # should be able to see that asymmetry directly in this one line.
    assert "guest_linux" not in prompt.split("succeeded:")[1].split("\n")[0]


def test_prompt_tells_the_model_which_checks_already_ran_clean():
    """checks_performed (added 2026-10-19 - see EvidenceBundle's own
    docstring) - found from a real production RCA that cited "check
    subscription-manager status" as a missing_evidence gap even though
    SUBMAN runs unconditionally every scan and simply found nothing wrong.
    The prompt must surface what was already checked, and explicitly tell
    the model not to list an already-checked item as a gap or treat its
    silence as license to guess."""
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)
    bundle = _bundle().model_copy(update={
        "checks_performed": ["subscription-manager (entitlement) status", "disk usage"],
    })
    agent.diagnose(_cluster(bundle), bundle, near_misses=[], retrieval_context="")
    prompt = client.messages.last_kwargs["messages"][0]["content"]

    assert "CHECKS PERFORMED WITH NO ISSUES FOUND" in prompt
    assert "subscription-manager (entitlement) status" in prompt
    assert "disk usage" in prompt
    assert "do not list these under missing_evidence" in prompt


def test_prompt_omits_the_checks_performed_section_when_there_are_none():
    """No noise added to the prompt for a bundle whose collectors (e.g.
    Windows/Linux guest collection never ran, or an older EvidenceBundle)
    never populated checks_performed."""
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)
    bundle = _bundle()
    agent.diagnose(_cluster(bundle), bundle, near_misses=[], retrieval_context="")
    prompt = client.messages.last_kwargs["messages"][0]["content"]

    assert "CHECKS PERFORMED" not in prompt


def _assert_object_schema_satisfies_strict_mode(schema: Any, path: str = "$") -> None:
    """OpenAI's strict function-calling mode (Culprit's own tool schema has
    `"strict": True`) imposes two independent constraints on every object
    schema, both found the hard way: (1 - found 2026-10-18 from a real
    production 400 Bad Request) `required` must list every key in
    `properties` - "optional" there is expressed by the model supplying an
    empty/default value, not by omitting the key from `required` - both
    `ruled_out`'s and `immediate_fix_steps`'s item schemas had a property
    (`evidence_refs`, `expected_result` respectively) missing from
    `required`, and nothing caught it until a live OpenAI call rejected it
    outright; and (2 - found in review of that same fix, before it ever
    caused a real failure) every object schema must set
    `"additionalProperties": false` - true everywhere in the schema today,
    but the first version of this test only checked constraint 1, so a
    future object added without this would have passed the test and still
    400'd live, defeating the point of having the test at all. Walks the
    whole schema recursively so any future edit that reintroduces either
    violation - anywhere - fails a test instead of a live run."""
    if not isinstance(schema, dict):
        return
    if schema.get("type") == "object" and "properties" in schema:
        properties = set(schema["properties"])
        required = set(schema.get("required", []))
        missing = properties - required
        assert not missing, f"{path}: required is missing {missing} (strict mode needs every property required)"
        assert schema.get("additionalProperties") is False, f"{path}: must set additionalProperties: false for strict mode"
        for key, subschema in schema["properties"].items():
            _assert_object_schema_satisfies_strict_mode(subschema, f"{path}.properties.{key}")
    if schema.get("type") == "array" and "items" in schema:
        _assert_object_schema_satisfies_strict_mode(schema["items"], f"{path}.items")


def test_tool_schema_satisfies_openai_strict_mode_everywhere():
    assert _RCA_TOOL_SCHEMA["strict"] is True
    assert _RCA_TOOL_SCHEMA["input_schema"]["type"] == "object"
    _assert_object_schema_satisfies_strict_mode(_RCA_TOOL_SCHEMA["input_schema"])


def test_a_non_strict_providers_model_may_still_omit_the_newly_required_fields():
    """The 2026-10-18 schema fix added `evidence_refs`/`expected_result` to
    `required` purely to satisfy OpenAI's strict mode
    (shared/src/llm/openai_compatible.py::OpenAICompatibleClient only
    forwards "strict": true to the wire when the provider's
    `supports_strict_tool_schema` is True - false for DeepSeek and Qwen,
    see shared/tests/test_llm_adapters.py's own catalog test pinning
    that). Neither of those providers' APIs actually enforces `required`
    server-side, so their model is still free to omit these fields exactly
    as before the fix - this must still parse cleanly via
    models/rca.py::RuledOutCause/RemediationStep's own defaults, not
    raise, to prove the fix is a no-op for them rather than a regression."""
    non_strict_input = dict(_VALID_INPUT)
    non_strict_input["ruled_out"] = [{"candidate": "disk full", "reason": "disk had headroom"}]  # no evidence_refs
    non_strict_input["immediate_fix_steps"] = [{"order": 1, "instruction": "Run an extended window"}]  # no expected_result

    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=non_strict_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()

    result = agent.diagnose(_cluster(bundle), bundle)

    assert result.ruled_out[0].candidate == "disk full"
    assert result.ruled_out[0].evidence_refs == []  # RuledOutCause's own default, unaffected by the schema change
    assert result.remediation.immediate_fix[0].expected_result == ""  # RemediationStep's own default


# ── Multi-member evidence (2026-12-20) ──────────────────────────────────────
# Found live from real internal team feedback on an actual sent RCA: a
# 3-machine cluster whose members had 3 unrelated real root causes got one
# shared, generic finding - deep RCA only ever reasoned about the
# representative's own evidence. `diagnose()`'s new `members` parameter is
# what fixes this; `representative`-only calls (every test above this
# section) are unaffected, which is the whole point of defaulting it to
# `[representative]`.

def _other_bundle(name: str, error_code: str = "MaintenanceWindowExceeded", raw_ref: str = "ref-2") -> EvidenceBundle:
    machine = MachineIdentity(
        vm_id=f"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{name}",
        vm_name=name, resource_group="rg", subscription_id="s", os_family=OSFamily.LINUX,
    )
    outcome = PatchOutcome(status="Failed", error_code=error_code)
    events = [
        TimelineEvent(
            ts=datetime.now(timezone.utc), source=Source.AZURE_CONTROL_PLANE, kind="patch_result",
            summary=f"window exceeded on {name}", detail={}, raw_ref=raw_ref,
        )
    ]
    return EvidenceBundle(run_id="run-1", machine=machine, outcome=outcome, timeline=events, collection_started_at=datetime.now(timezone.utc))


def test_single_member_call_renders_no_other_machines_section():
    """Pins that every test above this point (none of which pass `members`)
    keeps behaving exactly as before - the multi-member rendering is
    purely additive."""
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)
    bundle = _bundle()
    agent.diagnose(_cluster(bundle), bundle, near_misses=[], retrieval_context="")
    prompt = client.messages.last_kwargs["messages"][0]["content"]
    assert "OTHER MACHINES IN THIS CLUSTER" not in prompt


def test_diagnose_renders_every_members_full_evidence_up_to_the_cap():
    rep = _bundle()
    other = _other_bundle("vm-2")
    cluster = cluster_run("run-1", [rep, other])[0]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)

    agent.diagnose(cluster, rep, near_misses=[], retrieval_context="", members=[rep, other])
    prompt = client.messages.last_kwargs["messages"][0]["content"]

    assert "OTHER MACHINES IN THIS CLUSTER (1 total)" in prompt
    assert "Machine: vm-2" in prompt
    assert "window exceeded on vm-2" in prompt
    assert "ref-2" in prompt


def test_diagnose_condenses_members_beyond_the_full_evidence_cap():
    from culprit.pipeline.rca_agent import _MAX_MEMBERS_WITH_FULL_EVIDENCE

    rep = _bundle()
    others = [_other_bundle(f"vm-{i}", raw_ref=f"ref-{i}") for i in range(2, 2 + _MAX_MEMBERS_WITH_FULL_EVIDENCE + 2)]
    all_members = [rep, *others]
    cluster = cluster_run("run-1", all_members)[0]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=dict(_VALID_INPUT))])
    client = FakeAnthropicClient(response)
    agent = DeepRCAAgent(client=client)

    agent.diagnose(cluster, rep, near_misses=[], retrieval_context="", members=all_members)
    prompt = client.messages.last_kwargs["messages"][0]["content"]

    # The cap counts the representative too, so _MAX_MEMBERS_WITH_FULL_EVIDENCE - 1
    # of the others get full evidence; the rest get a condensed line only.
    full_evidence_count = _MAX_MEMBERS_WITH_FULL_EVIDENCE - 1
    for other in others[:full_evidence_count]:
        assert f"Machine: {other.machine.vm_name}" in prompt
    condensed = others[full_evidence_count:]
    assert len(condensed) > 0
    for other in condensed:
        assert f"Machine: {other.machine.vm_name}" not in prompt
        assert f"- {other.machine.vm_name}: status=Failed error_code=MaintenanceWindowExceeded" in prompt


def test_diagnose_accepts_a_citation_from_a_non_representative_member():
    """Before this fix, citing anything but the representative's own
    raw_ref would have been flagged as fabricated - now that the model
    genuinely sees every shown member's evidence, a citation into any of
    them is legitimate."""
    rep = _bundle()
    other = _other_bundle("vm-2", raw_ref="ref-2")
    cluster = cluster_run("run-1", [rep, other])[0]
    input_citing_other = dict(_VALID_INPUT)
    input_citing_other["causal_chain"] = [{"order": 1, "statement": "Shared cause confirmed on vm-2", "evidence_refs": ["ref-2"]}]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=input_citing_other)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))

    result = agent.diagnose(cluster, rep, members=[rep, other])

    assert result.origin == ResultOrigin.DEEP_RCA  # not downgraded to unresolved
    assert result.causal_chain[0].evidence_refs == ["ref-2"]


def test_diagnose_still_rejects_a_ref_that_exists_in_no_shown_member():
    rep = _bundle()
    other = _other_bundle("vm-2", raw_ref="ref-2")
    cluster = cluster_run("run-1", [rep, other])[0]
    input_fabricated = dict(_VALID_INPUT)
    input_fabricated["causal_chain"] = [{"order": 1, "statement": "x", "evidence_refs": ["ref-does-not-exist"]}]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=input_fabricated)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))

    result = agent.diagnose(cluster, rep, members=[rep, other])

    assert result.cause_family == CauseFamily.UNRESOLVED
    assert split_unverifiable_reason(result.missing_evidence[0]) is not None


def test_cluster_is_uniform_and_non_uniform_note_parse_from_the_tool_call():
    non_uniform_input = dict(_VALID_INPUT)
    non_uniform_input["cluster_is_uniform"] = False
    non_uniform_input["non_uniform_note"] = "vm-2's own evidence shows a distinct agent/extension failure"
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=non_uniform_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()

    result = agent.diagnose(_cluster(bundle), bundle)

    assert result.cluster_is_uniform is False
    assert "distinct agent/extension failure" in result.non_uniform_note


def test_cluster_is_uniform_defaults_true_when_the_model_omits_it():
    """Same non-strict-provider leniency as every other field added to
    `required` purely for OpenAI's strict mode - see
    test_a_non_strict_providers_model_may_still_omit_the_newly_required_fields
    above."""
    input_without_uniformity_fields = dict(_VALID_INPUT)
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=input_without_uniformity_fields)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()

    result = agent.diagnose(_cluster(bundle), bundle)

    assert result.cluster_is_uniform is True
    assert result.non_uniform_note == ""


# ── Network/repository confidence guardrail (2026-12-20, proposal P3) ───────

def test_network_path_cause_with_no_guest_corroboration_is_capped():
    """The exact real-world scenario the fix was found from: a cluster
    titled 'Update source unreachable' whose only cited evidence was the
    control-plane error code, with no guest-level (DNS/connectivity)
    corroboration at all - must not be reported at high confidence."""
    network_input = dict(_VALID_INPUT)
    network_input["cause_family"] = "network_path"
    network_input["confidence"] = 0.9
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=network_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))
    bundle = _bundle()  # _bundle()'s one event is AZURE_CONTROL_PLANE only

    result = agent.diagnose(_cluster(bundle), bundle)

    assert result.confidence <= 0.6


def test_network_path_cause_with_guest_corroboration_is_not_capped_for_that_reason():
    """A genuine guest-side DNS/connectivity finding backing the same
    network_path conclusion must not trip this specific check (the
    low_diversity check may still apply independently if it's the only
    source, which is exactly what this test avoids by citing both)."""
    machine = MachineIdentity(
        vm_id="/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
        vm_name="vm-1", resource_group="rg", subscription_id="s", os_family=OSFamily.LINUX,
    )
    outcome = PatchOutcome(status="Failed", error_code="0x8024401c")
    events = [
        TimelineEvent(ts=datetime.now(timezone.utc), source=Source.AZURE_CONTROL_PLANE, kind="patch_result", summary="source unreachable", detail={}, raw_ref="ref-1"),
        TimelineEvent(ts=datetime.now(timezone.utc), source=Source.GUEST_LINUX, kind="dns_check", summary="DNS resolution failed for update endpoint", detail={}, raw_ref="ref-2"),
    ]
    bundle = EvidenceBundle(run_id="run-1", machine=machine, outcome=outcome, timeline=events, collection_started_at=datetime.now(timezone.utc))

    network_input = dict(_VALID_INPUT)
    network_input["cause_family"] = "network_path"
    network_input["confidence"] = 0.9
    network_input["causal_chain"] = [{"order": 1, "statement": "DNS resolution to the update endpoint failed", "evidence_refs": ["ref-1", "ref-2"]}]
    response = FakeResponse(content=[FakeBlock(type="tool_use", name=_TOOL_NAME, input=network_input)])
    agent = DeepRCAAgent(client=FakeAnthropicClient(response))

    result = agent.diagnose(_cluster(bundle), bundle)

    assert result.confidence == 0.9
