"""Thin Azure Blob Storage client wrapper - the one place
`culprit/serverless/blob_repository.py` and `blob_settings.py` actually
talk to Azure, so every other module just calls plain
get_json/put_json/update_json/put_bytes/generate_sas_url functions
without knowing or caring which SDK is behind them.

Auth: a connection string (`CULPRIT_BLOB_STORAGE_CONNECTION_STRING`) if
set - simplest for local/Azurite dev, and what `local.settings.json.example`
already uses for `AzureWebJobsStorage` - otherwise `DefaultAzureCredential`
against `CULPRIT_BLOB_ACCOUNT_URL` (the production shape: the Function
App's own managed identity, no secret sitting in app settings at all).
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, Callable

log = logging.getLogger(__name__)

_MAX_UPDATE_RETRIES = 5


@lru_cache
def _service_client():
    from azure.storage.blob import BlobServiceClient

    from culprit.config import settings

    if settings.blob_storage_connection_string:
        return BlobServiceClient.from_connection_string(settings.blob_storage_connection_string)
    if not settings.blob_account_url:
        raise RuntimeError(
            "No blob storage configured - set CULPRIT_BLOB_STORAGE_CONNECTION_STRING "
            "(local/Azurite dev) or CULPRIT_BLOB_ACCOUNT_URL (production, managed identity)."
        )
    from azure.identity import DefaultAzureCredential

    return BlobServiceClient(account_url=settings.blob_account_url, credential=DefaultAzureCredential())


@lru_cache
def _container_client(container: str):
    """Lazily creates the container on first use - this deployment has no
    bicep-provisioned container list to keep in sync (see this package's
    README for why that's a deliberate choice), so "the container doesn't
    exist yet" is a normal, expected first-run state, not an error."""
    client = _service_client().get_container_client(container)
    try:
        client.create_container()
    except Exception as exc:  # noqa: BLE001 - "already exists" is the overwhelmingly common case
        if "ContainerAlreadyExists" not in type(exc).__name__ and "ContainerAlreadyExists" not in str(exc):
            raise
    return client


def get_json(container: str, path: str) -> tuple[dict | None, str | None]:
    """Returns (parsed JSON body, etag) - `None, None` when the blob
    doesn't exist. The etag is handed back to `update_json`'s
    `expected_etag` to make a later write conditional on nothing else
    having changed this blob in between."""
    from azure.core.exceptions import ResourceNotFoundError

    blob = _container_client(container).get_blob_client(path)
    try:
        downloaded = blob.download_blob()
        data = json.loads(downloaded.readall())
        return data, downloaded.properties.etag
    except ResourceNotFoundError:
        return None, None


def put_json(container: str, path: str, data: dict, *, expected_etag: str | None = None) -> str:
    """Writes `data` as pretty-printed JSON. When `expected_etag` is given,
    the write is conditional (`If-Match`) - raises `azure.core.exceptions.
    ResourceModifiedError` if the blob changed since it was read, which
    `update_json` below catches and retries against. `expected_etag=None`
    means "create or overwrite unconditionally" (first write, or a
    caller that's deliberately not racing anything)."""
    from azure.core.exceptions import ResourceNotFoundError
    from azure.storage.blob import ContentSettings

    blob = _container_client(container).get_blob_client(path)
    body = json.dumps(data, indent=2, default=str).encode("utf-8")
    kwargs: dict[str, Any] = {"overwrite": True, "content_settings": ContentSettings(content_type="application/json")}
    if expected_etag is not None:
        kwargs = {"overwrite": True, "content_settings": kwargs["content_settings"], "etag": expected_etag, "match_condition": _match_condition()}
    try:
        result = blob.upload_blob(body, **kwargs)
    except ResourceNotFoundError:
        # expected_etag was given but the blob doesn't exist yet - the
        # caller's compare-and-swap loop (update_json) handles this by
        # re-reading (None, None) and retrying as a fresh create.
        raise
    return result["etag"]


def _match_condition():
    from azure.core import MatchConditions

    return MatchConditions.IfNotModified


def update_json(
    container: str, path: str, mutate: Callable[[dict | None], dict], *, retries: int = _MAX_UPDATE_RETRIES
) -> dict:
    """Read-modify-write with ETag-conditional retry - the standard,
    sufficient answer (per the feasibility investigation) for two
    overlapping runs both wanting to update the same small index/audit
    blob: `mutate(current_or_None) -> new_dict` is called fresh on every
    retry attempt, so it must be a pure function of its input, not
    something that accumulates state across calls itself."""
    from azure.core.exceptions import ResourceExistsError, ResourceModifiedError

    attempt = 0
    while True:
        attempt += 1
        current, etag = get_json(container, path)
        new_value = mutate(current)
        try:
            put_json(container, path, new_value, expected_etag=etag)
            return new_value
        except (ResourceModifiedError, ResourceExistsError):
            if attempt >= retries:
                raise
            log.warning("update_json: conditional write lost a race on %s/%s, retrying (attempt %d)", container, path, attempt)
            continue


def list_json(container: str, prefix: str) -> list[dict]:
    """Downloads and parses every blob under `prefix` - the bounded
    fan-out read `historical_cluster_keys`/`_load_fleet_report_core`'s
    cluster/machine-outcome listing depend on. Always small in practice:
    a run's own cluster count or machine count, never the whole
    container (see blob_repository.py's own module docstring for why
    that bound holds)."""
    client = _container_client(container)
    out = []
    for item in client.list_blobs(name_starts_with=prefix):
        data, _etag = get_json(container, item.name)
        if data is not None:
            out.append(data)
    return out


def put_bytes(container: str, path: str, data: bytes, *, content_type: str = "application/octet-stream") -> None:
    from azure.storage.blob import ContentSettings

    blob = _container_client(container).get_blob_client(path)
    blob.upload_blob(data, overwrite=True, content_settings=ContentSettings(content_type=content_type))


def generate_sas_url(container: str, path: str, *, expiry_days: int | None = None) -> str:
    """A time-limited, standalone URL that works for an arbitrary email
    recipient with no Azure credentials of their own - the access-control
    model picked for the per-run report.zip (see
    `culprit/serverless/README.md`'s "Blob storage, no DB" section):
    the blob itself stays private, this signed URL is what's embedded in
    the notification email and expires on its own rather than needing a
    separate cleanup step."""
    from azure.storage.blob import BlobSasPermissions, generate_blob_sas

    from culprit.config import settings

    client = _container_client(container)
    blob_client = client.get_blob_client(path)
    days = expiry_days if expiry_days is not None else settings.blob_sas_expiry_days
    expiry = datetime.now(timezone.utc) + timedelta(days=days)

    account_name = client.account_name
    account_key = getattr(client.credential, "account_key", None)
    if account_key:
        sas_token = generate_blob_sas(
            account_name=account_name,
            container_name=container,
            blob_name=path,
            account_key=account_key,
            permission=BlobSasPermissions(read=True),
            expiry=expiry,
        )
    else:
        # Managed-identity auth has no account key to sign with locally -
        # request a user-delegation key from the service first (the
        # standard Azure AD-auth equivalent of an account-key SAS).
        delegation_key = _service_client().get_user_delegation_key(
            key_start_time=datetime.now(timezone.utc), key_expiry_time=expiry
        )
        sas_token = generate_blob_sas(
            account_name=account_name,
            container_name=container,
            blob_name=path,
            user_delegation_key=delegation_key,
            permission=BlobSasPermissions(read=True),
            expiry=expiry,
        )
    return f"{blob_client.url}?{sas_token}"
