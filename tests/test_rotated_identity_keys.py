# tests/test_rotated_identity_keys.py
"""Rotated identity keys (``keyRotationInformation``) as key candidates.

A tracker whose own reports no longer decrypt with the identity key in
``encryptedUserSecrets`` may list a rotated key in ``keyRotationInformation``.
The decrypt path tries it after the paired key and hands it on as a
candidate; the key check reports whether it yields the stored derived keys.
All key bytes here are arbitrary test values.
"""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest

from custom_components.googlefindmy.FMDNCrypto.sha import calculate_truncated_sha256
from custom_components.googlefindmy.key_check import (
    async_check_device_keys,
    fingerprint,
    registration_report,
)
from custom_components.googlefindmy.KeyBackup.cloud_key_decryptor import encrypt_aes_gcm
from custom_components.googlefindmy.NovaApi.ExecuteAction.LocateTracker import (
    decrypt_locations,
)
from custom_components.googlefindmy.ProtoDecoders import Common_pb2, DeviceUpdate_pb2

PAIRED_KEY = bytes(range(32))
ROTATED_KEY = bytes(range(64, 96))
PAIRED_BLOB = b"\xa1" * 60
ROTATED_BLOB = b"\xb2" * 60
OTHER_BLOB = b"\xc3" * 60
CANONICAL_ID = "account:device-1"
_LATITUDE_E7 = 491_234_567


def _rotation(*blobs: bytes) -> bytes:
    rotation = DeviceUpdate_pb2.DeviceRegistration.KeyRotationInformation()
    for blob in blobs:
        entry = rotation.rotatedEIKs.add()
        entry.encryptedEIK = blob
        entry.creationDate.seconds = 1_796_428_800  # 2026-12-05
    return rotation.SerializeToString()


def _registration(*, derived_from: bytes, rotated: tuple[bytes, ...]) -> Any:
    registration = DeviceUpdate_pb2.DeviceRegistration()
    registration.encryptedUserSecrets.encryptedIdentityKey = PAIRED_BLOB
    registration.encryptedUserSecrets.ownerKeyVersion = 1
    registration.recoveryKey = calculate_truncated_sha256(derived_from, 0x01)
    registration.ringKey = calculate_truncated_sha256(derived_from, 0x02)
    registration.unwantedTrackingKey = calculate_truncated_sha256(derived_from, 0x03)
    if rotated:
        registration.keyRotationInformation = _rotation(*rotated)
    return registration


# --- reading the field ---


def test_an_absent_or_empty_field_lists_no_rotated_key() -> None:
    registration = DeviceUpdate_pb2.DeviceRegistration()
    assert decrypt_locations.rotated_encrypted_identity_keys(registration) == []
    assert decrypt_locations.rotated_encrypted_identity_keys(None) == []


def test_a_field_that_does_not_parse_lists_no_rotated_key() -> None:
    registration = DeviceUpdate_pb2.DeviceRegistration()
    registration.keyRotationInformation = b"\xff\xff\xff"
    assert decrypt_locations.rotated_encrypted_identity_keys(registration) == []


def test_rotated_keys_are_listed_in_order_and_empty_entries_left_out() -> None:
    registration = _registration(
        derived_from=ROTATED_KEY, rotated=(ROTATED_BLOB, b"", OTHER_BLOB)
    )
    assert decrypt_locations.rotated_encrypted_identity_keys(registration) == [
        ROTATED_BLOB,
        OTHER_BLOB,
    ]


@pytest.mark.asyncio
async def test_only_keys_that_decrypt_are_returned_once_each(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[bytes] = []

    async def fake_unwrap(blob: bytes, **_kwargs: Any) -> bytes | None:
        calls.append(blob)
        return ROTATED_KEY if blob == ROTATED_BLOB else None

    monkeypatch.setattr(
        decrypt_locations, "_unwrap_encrypted_identity_key", fake_unwrap
    )
    registration = _registration(
        derived_from=ROTATED_KEY, rotated=(ROTATED_BLOB, OTHER_BLOB, ROTATED_BLOB)
    )

    keys = await decrypt_locations.async_rotated_identity_keys(
        registration, cache=object()
    )

    assert keys == [ROTATED_KEY]
    assert calls == [ROTATED_BLOB, OTHER_BLOB, ROTATED_BLOB]


# --- the decrypt path ---


def _update_with_own_report(key: bytes, *, rotated: tuple[bytes, ...]) -> Any:
    """Build a DeviceUpdate with one own report sealed with ``key``."""
    update = DeviceUpdate_pb2.DeviceUpdate()
    registration = update.deviceMetadata.information.deviceRegistration
    # 32 bytes: the 60-byte early unwrap of the paired key stays out of the run.
    registration.encryptedUserSecrets.encryptedIdentityKey = b"\x11" * 32
    if rotated:
        registration.keyRotationInformation = _rotation(*rotated)
    reports = update.deviceMetadata.information.locationInformation.reports
    recent = reports.recentLocationAndNetworkLocations
    recent.recentLocationTimestamp.seconds = 1_700_000_000
    location = recent.recentLocation
    location.status = Common_pb2.Status.LAST_KNOWN
    location.geoLocation.accuracy = 5.0
    plaintext = DeviceUpdate_pb2.Location()
    plaintext.latitude = _LATITUDE_E7
    plaintext.longitude = 108_765_432
    report = location.geoLocation.encryptedReport
    report.publicKeyRandom = b""  # empty -> own report
    report.encryptedLocation = encrypt_aes_gcm(
        hashlib.sha256(key).digest(), plaintext.SerializeToString()
    )
    report.isOwnReport = True
    return update


def _patch_keys(
    monkeypatch: pytest.MonkeyPatch, *, rotated_key: bytes | None
) -> list[bytes]:
    """Paired key from retrieval, rotated key from the unwrap; record AES keys."""
    tried: list[bytes] = []
    real_offload = decrypt_locations._offload_decrypt_aes

    async def fake_retrieve(*_args: object, **_kwargs: object) -> list[bytes]:
        return [PAIRED_KEY]

    async def fake_unwrap(blob: bytes, **_kwargs: Any) -> bytes | None:
        return rotated_key if blob == ROTATED_BLOB else None

    async def spy_offload(identity_key: bytes, encrypted: bytes) -> bytes:
        tried.append(bytes(identity_key))
        return await real_offload(identity_key, encrypted)

    monkeypatch.setattr(decrypt_locations, "async_retrieve_identity_key", fake_retrieve)
    monkeypatch.setattr(
        decrypt_locations, "_unwrap_encrypted_identity_key", fake_unwrap
    )
    monkeypatch.setattr(decrypt_locations, "_offload_decrypt_aes", spy_offload)
    return tried


@pytest.mark.asyncio
async def test_an_own_report_sealed_with_the_rotated_key_is_decrypted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried = _patch_keys(monkeypatch, rotated_key=ROTATED_KEY)

    result = await decrypt_locations.async_decrypt_location_response_locations(
        _update_with_own_report(ROTATED_KEY, rotated=(ROTATED_BLOB,)), cache=object()
    )

    # The paired key is tried first, the rotated key after it.
    assert tried == [PAIRED_KEY, ROTATED_KEY]
    assert len(result) == 1
    assert result[0]["latitude"] == pytest.approx(_LATITUDE_E7 / 1e7)
    # The key that opened the report becomes the identity key, and both
    # reach the candidates the Bluetooth matching derives EIDs from.
    assert result[0]["identity_key"] == ROTATED_KEY
    assert set(result[0]["identity_key_candidates"]) == {PAIRED_KEY, ROTATED_KEY}


@pytest.mark.asyncio
async def test_the_paired_key_stays_first_when_it_still_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried = _patch_keys(monkeypatch, rotated_key=ROTATED_KEY)

    result = await decrypt_locations.async_decrypt_location_response_locations(
        _update_with_own_report(PAIRED_KEY, rotated=(ROTATED_BLOB,)), cache=object()
    )

    assert tried == [PAIRED_KEY]
    assert result[0]["identity_key"] == PAIRED_KEY
    assert result[0]["identity_key_candidates"] == [PAIRED_KEY, ROTATED_KEY]


@pytest.mark.asyncio
async def test_a_rotated_key_that_does_not_decrypt_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried = _patch_keys(monkeypatch, rotated_key=None)

    with pytest.raises(decrypt_locations.OwnReportIdentityMismatchError):
        await decrypt_locations.async_decrypt_location_response_locations(
            _update_with_own_report(ROTATED_KEY, rotated=(ROTATED_BLOB,)),
            cache=object(),
        )

    assert tried == [PAIRED_KEY]


@pytest.mark.asyncio
async def test_a_failing_rotated_key_lookup_does_not_cost_the_paired_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried = _patch_keys(monkeypatch, rotated_key=None)

    async def broken(*_args: object, **_kwargs: object) -> list[bytes]:
        raise RuntimeError("owner key unavailable")

    monkeypatch.setattr(decrypt_locations, "async_rotated_identity_keys", broken)

    result = await decrypt_locations.async_decrypt_location_response_locations(
        _update_with_own_report(PAIRED_KEY, rotated=(ROTATED_BLOB,)), cache=object()
    )

    assert tried == [PAIRED_KEY]
    assert result[0]["identity_key_candidates"] == [PAIRED_KEY]


# --- the key check ---


def test_the_report_tells_which_key_the_derived_keys_belong_to() -> None:
    registration = _registration(
        derived_from=ROTATED_KEY, rotated=(ROTATED_BLOB, OTHER_BLOB)
    )

    report = registration_report(
        registration,
        [PAIRED_KEY],
        {ROTATED_BLOB: ROTATED_KEY, OTHER_BLOB: None},
    )

    assert report["derived_keys"]["ring_key"]["matches"] is False
    first, second = report["key_rotation"]["rotated_keys"]
    assert first["decrypted"] is True
    assert first["fingerprint"] == fingerprint(ROTATED_KEY)
    assert {name: item["matches"] for name, item in first["derived_keys"].items()} == {
        "recovery_key": True,
        "ring_key": True,
        "unwanted_tracking_key": True,
    }
    assert second == {
        "encrypted_key_length": 60,
        "creation_date": "2026-12-05",
        "rotation_request_date": None,
        "decrypted": False,
        "fingerprint": None,
        "derived_keys": None,
    }
    text = json.dumps(report)
    for value in (ROTATED_KEY, ROTATED_BLOB, OTHER_BLOB):
        assert value.hex() not in text
        assert repr(value) not in text


def test_without_decryption_the_rotated_entries_keep_their_old_form() -> None:
    registration = _registration(derived_from=PAIRED_KEY, rotated=(ROTATED_BLOB,))
    (entry,) = registration_report(registration, [PAIRED_KEY])["key_rotation"][
        "rotated_keys"
    ]
    assert set(entry) == {
        "encrypted_key_length",
        "creation_date",
        "rotation_request_date",
    }


def _device_list(registration: Any) -> Any:
    device_list = DeviceUpdate_pb2.DevicesList()
    device = device_list.deviceMetadata.add()
    device.identifierInformation.canonicIds.canonicId.add().id = "device-1"
    device.information.deviceRegistration.CopyFrom(registration)
    return device_list


@pytest.mark.asyncio
async def test_the_check_decrypts_each_rotated_key_with_the_unwrap() -> None:
    registration = _registration(
        derived_from=ROTATED_KEY, rotated=(ROTATED_BLOB, OTHER_BLOB)
    )
    unwrapped: list[bytes] = []

    async def unwrap(blob: bytes) -> bytes | None:
        unwrapped.append(blob)
        if blob == OTHER_BLOB:
            raise RuntimeError("does not decrypt")
        return ROTATED_KEY

    async def decrypt(_blob: bytes, _version: int | None) -> list[bytes]:
        return [PAIRED_KEY]

    async def fetch() -> Any:
        return _device_list(registration)

    report = await async_check_device_keys(
        SimpleNamespace(_device_location_data={}, data=[], _last_device_list=[]),
        canonical_id=CANONICAL_ID,
        registry_id=None,
        resolver_identities=[],
        decrypt=decrypt,
        fetch_device_list=fetch,
        unwrap=unwrap,
    )

    assert unwrapped == [ROTATED_BLOB, OTHER_BLOB]
    first, second = report["registration"]["key_rotation"]["rotated_keys"]
    assert first["decrypted"] is True
    assert first["derived_keys"]["ring_key"]["matches"] is True
    assert second["decrypted"] is False
