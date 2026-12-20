"""culprit/serverless/blob_store.py::update_json - the one piece of real,
non-SDK-passthrough logic in this module: the ETag-conditional
read-modify-write retry loop the feasibility investigation flagged as the
standard, sufficient answer for two overlapping runs racing the same
small index/audit blob (see blob_repository.py's own module docstring).

Tested against get_json/put_json directly (monkeypatched to a tiny fake
store), not the real Azure SDK - this is the one function in blob_store.py
with actual control flow worth a real behavioral test; the rest is thin
SDK passthrough, exercised indirectly by every blob_repository.py/
blob_settings.py test instead (see test_serverless_blob_repository.py's
own module docstring)."""
from __future__ import annotations

import pytest

from culprit.serverless import blob_store


class FakeStoreForUpdateJson:
    """Like test_serverless_blob_repository.py's FakeBlobStore, but with
    a hook to simulate a concurrent writer racing in between this test's
    own get_json and put_json calls - the exact scenario update_json's
    retry loop exists for."""

    def __init__(self):
        self._data: dict[tuple[str, str], tuple[dict, str]] = {}
        self._etag_counter = 0
        self.put_attempts = 0
        self.race_once = False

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

        self.put_attempts += 1
        if self.race_once:
            # Simulate a concurrent writer having changed the blob after
            # this call's own get_json read it but before its put_json -
            # fires exactly once, so the next retry succeeds.
            self.race_once = False
            raise ResourceModifiedError("etag mismatch (simulated concurrent writer)")

        current = self._data.get((container, path))
        if expected_etag is not None:
            current_etag = current[1] if current else None
            if current_etag != expected_etag:
                raise ResourceModifiedError("etag mismatch")
        new_etag = self._next_etag()
        self._data[(container, path)] = (data, new_etag)
        return new_etag


@pytest.fixture
def fake(monkeypatch):
    store = FakeStoreForUpdateJson()
    monkeypatch.setattr(blob_store, "get_json", store.get_json)
    monkeypatch.setattr(blob_store, "put_json", store.put_json)
    return store


def test_update_json_creates_a_new_blob_when_none_exists(fake):
    result = blob_store.update_json("c", "p.json", lambda current: {"n": (current or {}).get("n", 0) + 1})

    assert result == {"n": 1}


def test_update_json_mutates_the_existing_value(fake):
    blob_store.update_json("c", "p.json", lambda current: {"n": 1})
    result = blob_store.update_json("c", "p.json", lambda current: {"n": current["n"] + 1})

    assert result == {"n": 2}


def test_update_json_retries_once_when_a_concurrent_writer_wins_the_race(fake):
    blob_store.update_json("c", "p.json", lambda current: {"n": 1})
    fake.race_once = True

    result = blob_store.update_json("c", "p.json", lambda current: {"n": current["n"] + 1})

    assert result == {"n": 2}  # still correct, despite the simulated race
    assert fake.put_attempts == 3  # 1 (initial write) + 1 (raced) + 1 (succeeded)


def test_update_json_gives_up_after_the_retry_budget_is_exhausted(fake, monkeypatch):
    from azure.core.exceptions import ResourceModifiedError

    def always_race(container, path, data, *, expected_etag=None):
        raise ResourceModifiedError("etag mismatch (always)")

    monkeypatch.setattr(blob_store, "put_json", always_race)

    with pytest.raises(ResourceModifiedError):
        blob_store.update_json("c", "p.json", lambda current: {"n": 1}, retries=3)
