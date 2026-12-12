# custom_components/googlefindmy/key_check.py
"""Read-only comparison of the key material held for one tracker.

A tracker that is heard but matched at no beacon clock leaves one question:
is the identity key the integration derives EIDs from the one the tracker
runs on? The key reaches the resolver through several places, and they are
read in a fixed order (``IdentityOperations.get_active_device_identities``):

* ``cache``: the coordinator's per-device record, written by the decrypt
  path, so its plaintext key is the one the newest decrypted report carried;
* ``live``: the row of the current coordinator data;
* ``last``: the row of the last device list;
* ``fresh``: the device list fetched from Google for this check alone
  (``refresh``), which is handed to nobody and stored nowhere.

:func:`async_check_device_keys` reads each of them separately, decrypts the
encrypted identity key each one carries, and reports whether they agree with
each other and with the keys the resolver uses. For the fresh registration
it also reports whether the ring, recovery and unwanted tracking protection
keys stored with it are the ones the decrypted identity key yields (the
specification derives all three from it), and whether the registration lists
rotated identity keys.

Privacy (root ``AGENTS.md``, section 5): the report holds truth values,
counts, lengths, UTC calendar dates and :func:`fingerprint` values, never a
key, an EID, an address, an identifier or a name. Nothing here logs.

Reads only: no record, row or anchor is written. The two functions that
reach outside, :func:`async_decrypt_identity_key` and
:func:`async_fetch_device_list`, go through the regular request paths, which
may renew the owner key or the access token in the entry's token cache as
any update does (``docs/FMDN.md``, section S14, "What it touches").
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from google.protobuf.message import DecodeError

from .coordinator.helpers.identity import (
    extract_pair_date,
    extract_secrets_creation_date,
)
from .FMDNCrypto.sha import calculate_truncated_sha256
from .NovaApi.ExecuteAction.LocateTracker.decrypt_locations import (
    async_retrieve_identity_key,
    rotated_encrypted_identity_keys,
)
from .NovaApi.ListDevices.nbe_list_devices import async_request_device_list
from .ProtoDecoders import Common_pb2, DeviceUpdate_pb2

SOURCE_CACHE: Final = "cache"
SOURCE_LIVE: Final = "live"
SOURCE_LAST: Final = "last"
SOURCE_FRESH: Final = "fresh"

# Outcomes of the fresh fetch besides a registration.
FRESH_NOT_LISTED: Final = "device_not_listed"
FRESH_NO_REGISTRATION: Final = "no_registration"

# Wall-clock limit of each step that may reach the network.
STEP_TIMEOUT_S: Final = 30.0

IDENTITY_KEY_LENGTH: Final = 32

# A fingerprint is this many hex characters: 16 bits of a hash. Enough to
# tell the handful of keys of one device apart (two different keys share a
# fingerprint once in 65 536), and no help in finding a 256-bit key.
FINGERPRINT_HEX_CHARS: Final = 4

# The hash is taken over this label and the value, so that a fingerprint is
# no prefix of a value used elsewhere: SHA-256 over the bare identity key is
# the key own location reports are encrypted with.
_FINGERPRINT_LABEL: Final = b"googlefindmy.check_device_keys\x00"

# The keys the specification derives from the identity key, by the byte it
# appends before hashing (Find Hub Network Accessory Specification,
# "Authentication"), and the registration field each is stored in.
_DERIVED_KEYS: Final[tuple[tuple[str, int, str], ...]] = (
    ("recovery_key", 0x01, "recoveryKey"),
    ("ring_key", 0x02, "ringKey"),
    ("unwanted_tracking_key", 0x03, "unwantedTrackingKey"),
)

_UNIX_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)

DecryptIdentityKey = Callable[[bytes, int | None], Awaitable[Sequence[bytes]]]
FetchDeviceList = Callable[[], Awaitable[Any]]
UnwrapIdentityKey = Callable[[bytes], Awaitable[bytes | None]]


def fingerprint(value: bytes) -> str:
    """Return the short fingerprint of ``value`` for a report.

    Equal values give equal fingerprints, in every call and every source,
    which is all a comparison needs. See :data:`FINGERPRINT_HEX_CHARS` for
    why so short and :data:`_FINGERPRINT_LABEL` for the label.
    """
    digest = hashlib.sha256(_FINGERPRINT_LABEL + value).hexdigest()
    return digest[:FINGERPRINT_HEX_CHARS]


def utc_date(seconds: object) -> str | None:
    """Return the UTC calendar date of a Unix time, ``None`` if there is none.

    Zero and less count as none: zero is what an unset protobuf field reads
    as, and the dates compared here (pairing, secrets creation, reports)
    never lie before 1970.
    """
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return None
    if seconds <= 0:
        return None
    try:
        return (_UNIX_EPOCH + timedelta(seconds=int(seconds))).date().isoformat()
    except OverflowError:
        return None


def _as_bytes(value: object) -> bytes | None:
    """Return a key or blob as bytes; rows carry bytes or hex text."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value) or None
    if isinstance(value, str) and value:
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None


def _as_keys(value: object) -> list[bytes]:
    """Return the identity keys in ``value``: one key or a collection of them."""
    if isinstance(value, (bytes, bytearray, str)):
        one = _as_bytes(value)
        return [one] if one is not None else []
    if isinstance(value, Iterable):
        return [key for item in value if (key := _as_bytes(item)) is not None]
    return []


def _unique(keys: Iterable[bytes]) -> tuple[bytes, ...]:
    """Drop repeats, keep the order."""
    return tuple(dict.fromkeys(keys))


def _first(row: Mapping[str, Any], *names: str) -> object:
    """Return the first value of ``row`` under ``names`` that is set."""
    for name in names:
        value = row.get(name)
        if value is not None:
            return value
    return None


def _plain_int(value: object) -> int | None:
    """Return a positive whole number, also from its text form.

    Zero is ``None``: it is what an unset protobuf field reads as.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.isdigit():
        return int(value) or None
    return None


@dataclass(slots=True)
class SourceKeys:
    """What one source holds for the device. Key bytes stay in here.

    Attributes:
        name: One of the ``SOURCE_*`` constants.
        present: Whether the source has a record of the device at all.
        identity_keys: Plaintext identity keys the record carries.
        encrypted_identity_key: The encrypted identity key of the record.
        owner_key_version: The owner key version stored with it.
        encrypted_account_key: The encrypted Fast Pair account key.
        pair_date: Pairing date, Unix time.
        secrets_creation_date: Creation date of the secrets, Unix time.
        own_report: For the cache: whether the newest report was an own one.
        report_time: For the cache: time of the newest report, Unix time.
        decrypted: What ``encrypted_identity_key`` decrypts to now.
        decrypt_error: Class name of what the decryption raised, if anything.
    """

    name: str
    present: bool = False
    identity_keys: tuple[bytes, ...] = field(default=(), repr=False)
    encrypted_identity_key: bytes | None = field(default=None, repr=False)
    owner_key_version: int | None = None
    encrypted_account_key: bytes | None = field(default=None, repr=False)
    pair_date: int | None = None
    secrets_creation_date: int | None = None
    own_report: bool | None = None
    report_time: float | None = None
    decrypted: tuple[bytes, ...] = field(default=(), repr=False)
    decrypt_error: str | None = None

    @property
    def keys(self) -> tuple[bytes, ...]:
        """Every identity key the source yields: carried or decrypted."""
        return _unique((*self.identity_keys, *self.decrypted))


def read_row(name: str, row: Mapping[str, Any] | None) -> SourceKeys:
    """Read what a coordinator record holds, under the names it may use."""
    if not isinstance(row, Mapping):
        return SourceKeys(name)
    # The names the coordinator itself reads a key by (``coordinator/
    # identity.py``): rows carry the snake_case form or the camelCase form of
    # the payload. A key of another length than an identity key is left out,
    # as the coordinator discards it too.
    plaintext = _as_keys(_first(row, "identity_key", "identityKey", "eik"))
    plaintext += _as_keys(
        _first(row, "identity_key_candidates", "identityKeyCandidates")
    )
    own_report = row.get("is_own_report")
    report_time = row.get("last_seen")
    return SourceKeys(
        name,
        present=True,
        identity_keys=_unique(
            key for key in plaintext if len(key) == IDENTITY_KEY_LENGTH
        ),
        encrypted_identity_key=_as_bytes(
            _first(row, "encrypted_identity_key", "encryptedIdentityKey")
        ),
        owner_key_version=_plain_int(row.get("owner_key_version")),
        encrypted_account_key=_as_bytes(
            _first(row, "encrypted_account_key", "encryptedAccountKey")
        ),
        pair_date=extract_pair_date(row),
        secrets_creation_date=extract_secrets_creation_date(row),
        own_report=own_report if isinstance(own_report, bool) else None,
        report_time=(
            float(report_time)
            if isinstance(report_time, (int, float))
            and not isinstance(report_time, bool)
            else None
        ),
    )


def _time_seconds(raw: object) -> int | None:
    """Read ``raw`` as a ``Time`` message; ``None`` if it is none or unset."""
    blob = _as_bytes(raw)
    if blob is None:
        return None
    message = Common_pb2.Time()
    try:
        message.ParseFromString(blob)
    except DecodeError:
        return None
    return _plain_int(message.seconds)


def read_registration(registration: Any) -> SourceKeys:
    """Read what a ``DeviceRegistration`` fetched for this check holds."""
    secrets = registration.encryptedUserSecrets
    creation = secrets.creationDate.seconds if secrets.HasField("creationDate") else 0
    return SourceKeys(
        SOURCE_FRESH,
        present=True,
        encrypted_identity_key=_as_bytes(secrets.encryptedIdentityKey),
        owner_key_version=_plain_int(secrets.ownerKeyVersion),
        encrypted_account_key=_as_bytes(secrets.encryptedAccountKey),
        pair_date=_plain_int(registration.pairDate),
        secrets_creation_date=_plain_int(creation),
    )


def _derived_keys_report(registration: Any, keys: Sequence[bytes]) -> dict[str, Any]:
    """Compare the stored derived keys with those the identity keys yield.

    ``matches`` is ``None`` where the comparison cannot be made: nothing is
    stored, no identity key was decrypted, or the stored value does not have
    the length of a derived key (it may then be stored in another form).
    """
    report: dict[str, Any] = {}
    for name, suffix, field_name in _DERIVED_KEYS:
        stored = _as_bytes(getattr(registration, field_name, None))
        matches: bool | None = None
        if stored is not None and keys:
            # Several keys only when the encrypted key decrypted in more than
            # one way; a match with any of them counts. All have one length.
            derived = [calculate_truncated_sha256(key, suffix) for key in keys]
            if len(stored) == len(derived[0]):
                matches = any(hmac.compare_digest(stored, item) for item in derived)
        report[name] = {
            "stored_length": len(stored) if stored is not None else 0,
            "matches": matches,
        }
    return report


def _key_rotation_report(
    registration: Any, rotated_keys: Mapping[bytes, bytes | None] | None = None
) -> dict[str, Any]:
    """Describe ``keyRotationInformation`` by counts, lengths and dates.

    The field and its form are taken from a reverse-engineered schema, so a
    blob that does not parse is reported as such instead of being guessed
    at. ``rotated_keys`` maps each rotated encrypted key to the identity key
    it decrypted to (``None``: it did not); without it nothing is decrypted
    and the entries carry no ``decrypted``, ``fingerprint`` or
    ``derived_keys``. ``derived_keys`` compares the registration's stored
    derived keys with those of the rotated key alone, which tells which of
    the keys Google holds the tracker was last set up with.
    """
    blob = _as_bytes(getattr(registration, "keyRotationInformation", None))
    report: dict[str, Any] = {
        "present": blob is not None,
        "length": len(blob) if blob is not None else 0,
        "parsed": None,
        "rotation_needed": None,
        "rotated_keys": [],
    }
    if blob is None:
        return report
    message = DeviceUpdate_pb2.DeviceRegistration.KeyRotationInformation()
    try:
        message.ParseFromString(blob)
    except DecodeError:
        report["parsed"] = False
        return report
    report["parsed"] = True
    report["rotation_needed"] = bool(message.keyRotationNeeded)
    entries: list[dict[str, Any]] = []
    for entry in message.rotatedEIKs:
        item: dict[str, Any] = {
            "encrypted_key_length": len(entry.encryptedEIK),
            "creation_date": utc_date(
                entry.creationDate.seconds if entry.HasField("creationDate") else 0
            ),
            "rotation_request_date": utc_date(
                entry.rotationRequestDate.seconds
                if entry.HasField("rotationRequestDate")
                else 0
            ),
        }
        if rotated_keys is not None:
            key = rotated_keys.get(bytes(entry.encryptedEIK))
            item["decrypted"] = key is not None
            item["fingerprint"] = fingerprint(key) if key is not None else None
            item["derived_keys"] = (
                _derived_keys_report(registration, [key]) if key is not None else None
            )
        entries.append(item)
    report["rotated_keys"] = entries
    return report


def registration_report(
    registration: Any,
    keys: Sequence[bytes],
    rotated_keys: Mapping[bytes, bytes | None] | None = None,
) -> dict[str, Any]:
    """Describe a fresh registration beyond what every source holds.

    ``keys`` are the identity keys its encrypted identity key decrypted to;
    ``rotated_keys`` is described in :func:`_key_rotation_report`.
    """
    secrets = registration.encryptedUserSecrets
    return {
        "is_shared": bool(registration.isShared),
        "encrypted_with_shared_secret": bool(secrets.encryptedWithSharedSecret),
        "previous_key_date": utc_date(_time_seconds(secrets.previousEikDate)),
        "first_secrets_creation_date": utc_date(
            _time_seconds(registration.firstSecretsCreationDate)
        ),
        "derived_keys": _derived_keys_report(registration, keys),
        "key_rotation": _key_rotation_report(registration, rotated_keys),
    }


def find_device(device_list: Any, canonical_id: str) -> Any | None:
    """Return the ``DeviceMetadata`` of ``canonical_id``, if it is listed.

    Compared by the last segment of the id, because a caller may hold it
    with or without its account prefix.
    """
    wanted = canonical_id.rsplit(":", 1)[-1]
    for device in device_list.deviceMetadata:
        info = device.identifierInformation
        for holder in (info.phoneInformation, info):
            for entry in holder.canonicIds.canonicId:
                if entry.id and entry.id.rsplit(":", 1)[-1] == wanted:
                    return device
    return None


def _blob_report(blob: bytes | None) -> dict[str, Any] | None:
    """Describe an encrypted blob by length and fingerprint."""
    if blob is None:
        return None
    return {"length": len(blob), "fingerprint": fingerprint(blob)}


def _same(values: Sequence[object]) -> bool | None:
    """Whether the sources that hold a value all hold the same one.

    ``None`` with fewer than two holders: there is nothing to compare.
    """
    held = [value for value in values if value is not None]
    if len(held) < 2:  # noqa: PLR2004 - a comparison needs two
        return None
    return all(value == held[0] for value in held)


def _source_report(
    source: SourceKeys, resolver_keys: Sequence[bytes]
) -> dict[str, Any]:
    """Describe one source without a byte of what it holds."""
    if not source.present:
        return {"present": False}
    yielded = source.keys
    report: dict[str, Any] = {
        "present": True,
        "identity_keys": [fingerprint(key) for key in source.identity_keys],
        "encrypted_identity_key": _blob_report(source.encrypted_identity_key),
        "owner_key_version": source.owner_key_version,
        "decrypts_to": [fingerprint(key) for key in source.decrypted],
        "decrypt_error": source.decrypt_error,
        "encrypted_account_key": _blob_report(source.encrypted_account_key),
        "pair_date": utc_date(source.pair_date),
        "secrets_creation_date": utc_date(source.secrets_creation_date),
        # Whether a key the resolver uses is among those this source yields;
        # None when one side has no key to compare.
        "resolver_key_found": (
            any(key in yielded for key in resolver_keys)
            if yielded and resolver_keys
            else None
        ),
        # Whether the plaintext keys the record carries are what its own
        # encrypted key decrypts to: False is a plaintext key left over from
        # an earlier registration.
        "plaintext_matches_encrypted": (
            any(key in source.decrypted for key in source.identity_keys)
            if source.identity_keys and source.decrypted
            else None
        ),
    }
    if source.name == SOURCE_CACHE:
        report["newest_report"] = {
            "own_report": source.own_report,
            "date": utc_date(source.report_time),
        }
    return report


def build_report(
    sources: Sequence[SourceKeys],
    *,
    resolver_keys: Sequence[bytes],
    resolver_pair_date: int | None,
    resolver_secrets_creation_date: int | None,
    refresh: bool,
) -> dict[str, Any]:
    """Assemble the report from what the sources hold. Pure."""
    present = [source for source in sources if source.present]
    key_sets = [set(source.keys) for source in present if source.keys]
    if resolver_keys:
        key_sets.append(set(resolver_keys))
    return {
        "refresh": refresh,
        "resolver": {
            "identity_keys": [fingerprint(key) for key in resolver_keys],
            "pair_date": utc_date(resolver_pair_date),
            "secrets_creation_date": utc_date(resolver_secrets_creation_date),
        },
        "sources": {
            source.name: _source_report(source, resolver_keys) for source in sources
        },
        "consistent": {
            # One identity key is common to the resolver and every source
            # that yields one.
            "identity_key": (
                bool(set.intersection(*key_sets))
                if len(key_sets) >= 2  # noqa: PLR2004 - a comparison needs two
                else None
            ),
            "encrypted_identity_key": _same(
                [source.encrypted_identity_key for source in present]
            ),
            "encrypted_account_key": _same(
                [source.encrypted_account_key for source in present]
            ),
            "pair_date": _same([source.pair_date for source in present]),
            "secrets_creation_date": _same(
                [source.secrets_creation_date for source in present]
            ),
        },
    }


def _row_of(rows: object, ids: Sequence[str]) -> Mapping[str, Any] | None:
    """Return the first row of a device list whose ``id`` is one of ``ids``."""
    if not isinstance(rows, Iterable) or isinstance(rows, (str, bytes, Mapping)):
        return None
    for row in rows:
        if isinstance(row, Mapping) and row.get("id") in ids:
            return row
    return None


def coordinator_sources(
    coordinator: Any, *, canonical_id: str, registry_id: str | None
) -> list[SourceKeys]:
    """Read the three places the coordinator builds an identity from.

    Each is read on its own, by the ids ``get_active_device_identities``
    looks a device up under: the canonical id, its last segment and the
    Home Assistant device id.
    """
    ids = tuple(
        dict.fromkeys(
            item
            for item in (canonical_id, canonical_id.rsplit(":", 1)[-1], registry_id)
            if item
        )
    )
    cache = getattr(coordinator, "_device_location_data", None)
    cached: Mapping[str, Any] | None = None
    if isinstance(cache, Mapping):
        cached = next(
            (row for key in ids if isinstance(row := cache.get(key), Mapping)), None
        )
    return [
        read_row(SOURCE_CACHE, cached),
        read_row(SOURCE_LIVE, _row_of(getattr(coordinator, "data", None), ids)),
        read_row(
            SOURCE_LAST, _row_of(getattr(coordinator, "_last_device_list", None), ids)
        ),
    ]


async def _decrypt_into(source: SourceKeys, decrypt: DecryptIdentityKey) -> None:
    """Decrypt the source's encrypted identity key and record the outcome.

    Whatever the crypto or network layer raises stays out of the report;
    only its class is kept.
    """
    blob = source.encrypted_identity_key
    if blob is None:
        return
    try:
        async with asyncio.timeout(STEP_TIMEOUT_S):
            keys = await decrypt(blob, source.owner_key_version)
    except Exception as err:  # noqa: BLE001 - the class is the finding
        source.decrypt_error = type(err).__name__
        return
    source.decrypted = _unique(
        bytes(key) for key in keys if len(key) == IDENTITY_KEY_LENGTH
    )


async def async_check_device_keys(  # noqa: PLR0913 - the collaborators of one check
    coordinator: Any,
    *,
    canonical_id: str,
    registry_id: str | None,
    resolver_identities: Sequence[Any],
    decrypt: DecryptIdentityKey,
    fetch_device_list: FetchDeviceList | None = None,
    unwrap: UnwrapIdentityKey | None = None,
) -> dict[str, Any]:
    """Compare the key material of one tracker across its sources.

    Reads only. With ``fetch_device_list`` the device list is fetched once
    more and read here; it is handed to nobody and stored nowhere.

    Args:
        coordinator: The coordinator of the device's config entry.
        canonical_id: The device's Google id.
        registry_id: The device's Home Assistant device id.
        resolver_identities: The identities the resolver would use for the
            device, with usable plaintext keys.
        decrypt: Turns an encrypted identity key and its owner key version
            into the identity keys it decrypts to.
        fetch_device_list: If given, returns a fresh ``DevicesList``.
        unwrap: If given, decrypts one rotated encrypted identity key of the
            fresh registration, ``None`` when it does not decrypt. It must
            have no side effects, unlike ``decrypt``, whose regular path may
            clear cached account keys after a failure.

    Returns:
        The report; see ``docs/FMDN.md``, section S14.
    """
    sources = coordinator_sources(
        coordinator, canonical_id=canonical_id, registry_id=registry_id
    )
    registration: Any | None = None
    fresh_error: str | None = None
    if fetch_device_list is not None:
        fresh = SourceKeys(SOURCE_FRESH)
        try:
            async with asyncio.timeout(STEP_TIMEOUT_S):
                device_list = await fetch_device_list()
        except Exception as err:  # noqa: BLE001 - the class is the finding
            fresh_error = type(err).__name__
        else:
            device = find_device(device_list, canonical_id)
            if device is None:
                fresh_error = FRESH_NOT_LISTED
            elif not device.information.HasField("deviceRegistration"):
                fresh_error = FRESH_NO_REGISTRATION
            else:
                registration = device.information.deviceRegistration
                fresh = read_registration(registration)
        sources.append(fresh)

    for source in sources:
        await _decrypt_into(source, decrypt)

    resolver_keys = _unique(
        key
        for identity in resolver_identities
        if (key := _as_bytes(getattr(identity, "identity_key", None))) is not None
        and len(key) == IDENTITY_KEY_LENGTH
    )
    # The identities of one device share its dates; the first stands for all.
    first = resolver_identities[0] if resolver_identities else None
    report = build_report(
        sources,
        resolver_keys=resolver_keys,
        resolver_pair_date=_plain_int(getattr(first, "pair_date", None)),
        resolver_secrets_creation_date=_plain_int(
            getattr(first, "secrets_creation_date", None)
        ),
        refresh=fetch_device_list is not None,
    )
    if fetch_device_list is not None:
        report["fresh_error"] = fresh_error
        rotated_keys: dict[bytes, bytes | None] | None = None
        if registration is not None and unwrap is not None:
            rotated_keys = {}
            for blob in rotated_encrypted_identity_keys(registration):
                try:
                    async with asyncio.timeout(STEP_TIMEOUT_S):
                        key = await unwrap(blob)
                except Exception:  # noqa: BLE001 - reported as not decrypted
                    key = None
                rotated_keys[blob] = (
                    bytes(key)
                    if key is not None and len(key) == IDENTITY_KEY_LENGTH
                    else None
                )
        # ``sources[-1]`` is the fresh source, appended last above.
        report["registration"] = (
            registration_report(registration, sources[-1].decrypted, rotated_keys)
            if registration is not None
            else None
        )
    return report


async def async_decrypt_identity_key(
    blob: bytes,
    owner_key_version: int | None,
    *,
    cache: Any,
    canonical_id: str,
) -> list[bytes]:
    """Decrypt an encrypted identity key the way the decrypt path does.

    Runs the function the regular path uses (both bit-flip states, the
    owner key and the shared key, the envelope form), so the result is what
    a location response with this encrypted key would give. That function
    keeps decrypted keys in memory under a hash of the encrypted key, which
    cannot serve the key of another encrypted key.
    """
    registration = DeviceUpdate_pb2.DeviceRegistration()
    registration.encryptedUserSecrets.encryptedIdentityKey = blob
    if owner_key_version:
        registration.encryptedUserSecrets.ownerKeyVersion = owner_key_version
    return await async_retrieve_identity_key(
        registration, cache=cache, device_id=canonical_id.rsplit(":", 1)[-1]
    )


async def async_fetch_device_list(*, session: Any, cache: Any) -> Any:
    """Fetch the device list from Google and return it parsed, unprocessed.

    The same request the poll sends. The response goes to the caller alone:
    not into the coordinator, its cache or the schema-drift comparison.
    """
    payload = await async_request_device_list(session=session, cache=cache)
    device_list = DeviceUpdate_pb2.DevicesList()
    device_list.ParseFromString(bytes.fromhex(payload))
    return device_list
