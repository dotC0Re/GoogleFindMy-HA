# tests/test_eid_resolver_clock_anchor.py
"""Beacon clock recovery in the resolver: buffer, search, anchor, windows.

A tracker that lost power keeps a shifted clock (``docs/FMDN.md`` S3.3.1):
it is heard, but its EIDs lie outside the windows around the pairing date.
These tests drive the path that finds such a clock among the unmatched
advertisements, stores it as a ``ClockAnchor`` and builds lookup windows
from it, with the real EID derivation and a synthetic key.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest

from custom_components.googlefindmy import eid_resolver as resolver_module
from custom_components.googlefindmy.coordinator import DeviceIdentity
from custom_components.googlefindmy.eid_clock_recovery import (
    RESULT_MATCH,
    RESULT_NO_MATCH,
    RESULT_NO_TARGETS,
    ClockAnchor,
)
from custom_components.googlefindmy.eid_resolver import (
    CLOCK_ANCHOR_TIME_BASIS,
    CLOCK_RECOVERY_BUSY,
    CLOCK_RECOVERY_NO_EIK,
    CLOCK_RECOVERY_NO_PAIR_DATE,
    GoogleFindMyEIDResolver,
    WorkItem,
    _anchor_fingerprint,
)
from custom_components.googlefindmy.FMDNCrypto.eid_generator import (
    ROTATION_PERIOD,
    EidVariant,
    generate_eid_variant,
)

# Synthetic keys, no relation to any real tracker.
EIK = hashlib.sha256(b"googlefindmy-test-clock-anchor-eik").digest()
OTHER_EIK = hashlib.sha256(b"googlefindmy-test-clock-anchor-other").digest()
LEGACY = EidVariant.LEGACY_SECP160R1_X20_BE

DAY = 24 * 60 * 60
NOW = 1_800_000_000
PAIR_DATE = NOW - 400 * DAY
# The tracker's clock fell three days and a bit behind: far outside the
# windows around the pairing date, which reach about 85 minutes.
LAG = 3 * DAY + 5_000
REGISTRY_ID = "reg-pop"


def _aligned(counter: int) -> int:
    return counter - counter % ROTATION_PERIOD


def _tracker_counter(at: int, *, lag: int = LAG) -> int:
    """Rotation-aligned counter of the simulated tracker at wall time ``at``."""
    return _aligned(at - PAIR_DATE - lag)


def _tracker_eid(at: int, *, lag: int = LAG, eik: bytes = EIK) -> bytes:
    """The EID the simulated tracker advertises at wall time ``at``."""
    return generate_eid_variant(eik, _tracker_counter(at, lag=lag), LEGACY)


def _identity(**overrides: Any) -> DeviceIdentity:
    fields: dict[str, Any] = {
        "registry_id": REGISTRY_ID,
        "canonical_id": "can-pop",
        "identity_key": EIK,
        "config_entry_id": "entry",
        "pair_date": PAIR_DATE,
    }
    fields.update(overrides)
    return DeviceIdentity(**fields)


class _Store:
    """Stand-in for ``homeassistant.helpers.storage.Store``."""

    def __init__(self, payload: Any = None) -> None:
        self.payload = payload
        self.saves = 0

    async def async_load(self) -> Any:
        return self.payload

    async def async_save(self, payload: Any) -> None:
        self.payload = payload
        self.saves += 1


class _Hass:
    """Minimal ``hass``: executor jobs run inline, scheduled work is kept."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}
        self.pending: list[asyncio.Task[Any]] = []

    async def async_add_executor_job(self, target: Any, *args: Any) -> Any:
        return target(*args)

    def async_create_background_task(
        self, coro: Any, name: str | None = None
    ) -> asyncio.Task[Any] | None:
        try:
            task = asyncio.get_running_loop().create_task(coro, name=name)
        except RuntimeError:
            # A synchronous test: nothing can run the coroutine.
            coro.close()
            return None
        self.pending.append(task)
        return task

    async_create_task = async_create_background_task

    async def drain(self) -> None:
        """Wait for everything the resolver scheduled, storage writes included."""
        while self.pending:
            await self.pending.pop(0)


class _Resolver(GoogleFindMyEIDResolver):
    """Resolver whose device list is set by the test instead of read from entries."""

    identities: list[DeviceIdentity]

    async def _collect_device_secrets(self) -> list[DeviceIdentity]:
        return list(self.identities)


def _new_resolver(
    *,
    identities: list[DeviceIdentity] | None = None,
    anchor_store: _Store | None = None,
) -> _Resolver:
    """Return a resolver on doubles, without timers and without a load task."""
    resolver = _Resolver.__new__(_Resolver)
    resolver.hass = _Hass()  # type: ignore[assignment]
    resolver._store = _Store()  # type: ignore[assignment]
    resolver._anchor_store = anchor_store or _Store()  # type: ignore[assignment]
    resolver._lookup = {}
    resolver._lookup_metadata = {}
    resolver._refresh_lock = asyncio.Lock()
    resolver._pending_refresh = False
    resolver._load_task = None
    resolver._unsub_interval = None
    resolver._unsub_alignment = None
    resolver._ensure_cache_defaults()
    resolver.identities = list(identities) if identities is not None else [_identity()]
    return resolver


def _anchor(**overrides: Any) -> ClockAnchor:
    fields: dict[str, Any] = {
        "device_id": REGISTRY_ID,
        "epoch": NOW - _tracker_counter(NOW) - ROTATION_PERIOD // 2,
        "pair_date": PAIR_DATE,
        "key_fingerprint": _anchor_fingerprint(EIK),
        "variant": LEGACY.value,
        "counter": _tracker_counter(NOW),
        "learned_at": NOW,
    }
    fields.update(overrides)
    return ClockAnchor(**fields)


@pytest.fixture
def at() -> Iterator[Any]:
    """Freeze the wall clock at ``NOW``; call the fixture to move it."""
    with patch("time.time", return_value=float(NOW)) as clock:

        def _set(value: int) -> None:
            clock.return_value = float(value)

        yield _set


def _hear(resolver: GoogleFindMyEIDResolver, eid: bytes) -> Any:
    """Feed one advertisement to the resolver, as the BLE scanner does."""
    return resolver.resolve_eid(eid)


# ---------------------------------------------------------------------------
# The whole path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_shifted_clock_is_recovered_and_resolves_afterwards(
    at: Any, caplog: pytest.LogCaptureFixture
) -> None:
    """Heard but unmatched, then searched, then matched on the normal path."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    eid = _tracker_eid(NOW)

    # The tracker is in range, but its EID is in no window.
    assert _hear(resolver, eid) is None

    caplog.set_level(logging.DEBUG)
    caplog.clear()
    report = await resolver.async_recover_beacon_clock(_identity())

    counter = _tracker_counter(NOW)
    offset = counter - _aligned(NOW - PAIR_DATE)
    assert report == {
        "result": RESULT_MATCH,
        "targets": 1,
        "listen_seconds": 0,
        "expected_basis": "pair_date",
        "expected_counter": _aligned(NOW - PAIR_DATE),
        "counters_checked": report["counters_checked"],
        "searched_from": _aligned(NOW - PAIR_DATE + DAY),
        "searched_to": counter,
        "variants": 4,
        "duration_s": report["duration_s"],
        "variant": LEGACY.value,
        "reversed": False,
        "counter": counter,
        "offset_seconds": offset,
        "offset_rotations": offset // ROTATION_PERIOD,
        "offset_days": round(offset / DAY, 2),
        "direction": "behind",
        "sighting_age_s": 0,
        "anchor_stored": True,
        "resolvable_now": True,
    }
    assert -LAG - ROTATION_PERIOD < offset <= -LAG + ROTATION_PERIOD
    # Every rotation boundary from one day ahead down to the match, once.
    assert report["counters_checked"] == (
        (report["searched_from"] - counter) // ROTATION_PERIOD + 1
    )

    # Neither the EID nor the key reaches a log record of the recovery.
    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert eid.hex() not in logged
    assert eid.hex()[:8] not in logged
    assert EIK.hex() not in logged
    assert EIK.hex()[:8] not in logged
    info = [r for r in caplog.records if r.levelno >= logging.INFO]
    assert [r.getMessage() for r in info] == [
        f"Beacon clock recovered for device {REGISTRY_ID}: "
        f"variant={LEGACY.value} offset={offset}s (behind) "
        f"counters_checked={report['counters_checked']} "
        f"duration={report['duration_s']:.1f}s"
    ]

    # The same advertisement now resolves, and the match creates the lock
    # that tracks the clock from here on.
    match = _hear(resolver, eid)
    assert match is not None
    assert match.device_id == REGISTRY_ID
    lock = resolver._locks[REGISTRY_ID]
    assert lock.time_basis == CLOCK_ANCHOR_TIME_BASIS
    assert lock.rotation_timestamp == counter

    # Two hours on, the tracker has rotated seven times and still resolves.
    at(NOW + 2 * 3600)
    await resolver.async_refresh(wait=True)
    later = _hear(resolver, _tracker_eid(NOW + 2 * 3600))
    assert later is not None
    assert later.device_id == REGISTRY_ID


@pytest.mark.asyncio
async def test_anchor_outlives_the_lock_and_a_restart(at: Any) -> None:
    """Days later and in a new process the stored anchor alone finds the tracker."""
    store = _Store()
    first = _new_resolver(anchor_store=store)
    await first.async_refresh(wait=True)
    assert _hear(first, _tracker_eid(NOW)) is None
    report = await first.async_recover_beacon_clock(_identity())
    assert report["result"] == RESULT_MATCH
    await first.hass.drain()  # type: ignore[attr-defined]
    assert store.saves == 1
    first.stop()

    # A new resolver: no lock, no learned offset, only the anchor file. The
    # tracker was out of range for five days, far beyond the 90 minutes a
    # lock survives without a sighting.
    at(NOW + 5 * DAY)
    second = _new_resolver(anchor_store=store)
    await second._async_load_clock_anchors()
    await second.async_refresh(wait=True)

    match = _hear(second, _tracker_eid(NOW + 5 * DAY))

    assert match is not None
    assert match.device_id == REGISTRY_ID
    assert second._locks[REGISTRY_ID].time_basis == CLOCK_ANCHOR_TIME_BASIS


@pytest.mark.asyncio
async def test_recovery_replaces_a_lock_on_the_old_clock(at: Any) -> None:
    """Battery changed minutes ago: the lock of the old clock must not win.

    The tracker resolved on its pairing date until the battery change, so a
    lock with that basis is still alive. Its basis hint narrows the build to
    the pairing date; kept, it would leave the new anchor out of the lookup.
    """
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    on_time = generate_eid_variant(EIK, _aligned(NOW - PAIR_DATE), LEGACY)
    assert _hear(resolver, on_time) is not None
    assert resolver._locks[REGISTRY_ID].time_basis == "pair_date"
    assert resolver._known_timebases[REGISTRY_ID] == "pair_date"

    shifted = _tracker_eid(NOW)
    assert _hear(resolver, shifted) is None
    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_MATCH
    assert report["resolvable_now"] is True
    assert REGISTRY_ID not in resolver._locks
    match = _hear(resolver, shifted)
    assert match is not None
    assert resolver._locks[REGISTRY_ID].time_basis == CLOCK_ANCHOR_TIME_BASIS
    assert resolver._locks[REGISTRY_ID].rotation_timestamp == _tracker_counter(NOW)


@pytest.mark.asyncio
async def test_clock_ahead_of_the_expectation_is_found_and_named(at: Any) -> None:
    """The search starts one day past the expectation; a fast clock is in it."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    ahead = -10 * 3600  # ten hours fast
    assert _hear(resolver, _tracker_eid(NOW, lag=ahead)) is None

    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_MATCH
    assert report["direction"] == "ahead"
    assert 10 * 3600 - ROTATION_PERIOD < report["offset_seconds"] <= 10 * 3600
    assert report["offset_rotations"] > 0
    assert report["resolvable_now"] is True


@pytest.mark.asyncio
async def test_clock_restarted_at_zero_is_found(at: Any) -> None:
    """A tracker without a saved clock restarts at zero; that is the last try."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    since_restart = 6 * 3600
    lag = NOW - PAIR_DATE - since_restart
    assert _hear(resolver, _tracker_eid(NOW, lag=lag)) is None

    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_MATCH
    assert report["counter"] == _aligned(since_restart)
    assert report["direction"] == "behind"
    assert report["offset_days"] == pytest.approx(-(400 - 0.25), abs=0.02)
    assert report["resolvable_now"] is True


@pytest.mark.asyncio
async def test_offset_is_measured_at_the_sighting_not_at_the_call(at: Any) -> None:
    """A target heard half an hour ago is compared with the counter of then."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    heard_at = NOW
    eid = _tracker_eid(heard_at)
    assert _hear(resolver, eid) is None

    at(NOW + 30 * 60)
    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_MATCH
    assert report["sighting_age_s"] == 30 * 60
    assert report["offset_seconds"] == _tracker_counter(heard_at) - _aligned(
        heard_at - PAIR_DATE
    )
    # The anchor windows are built for "now" and still reach the old EID.
    assert report["resolvable_now"] is True
    assert resolver._clock_anchors[REGISTRY_ID].learned_at == heard_at


@pytest.mark.asyncio
async def test_secrets_date_is_the_fallback_expectation(at: Any) -> None:
    """Without a pairing date the creation date of the secrets is used."""
    identity = _identity(pair_date=None, secrets_creation_date=PAIR_DATE)
    resolver = _new_resolver(identities=[identity])
    await resolver.async_refresh(wait=True)
    assert _hear(resolver, _tracker_eid(NOW)) is None

    report = await resolver.async_recover_beacon_clock(identity)

    assert report["result"] == RESULT_MATCH
    assert report["expected_basis"] == "secrets_creation_date"
    assert resolver._clock_anchors[REGISTRY_ID].pair_date is None


# ---------------------------------------------------------------------------
# Outcomes without a match
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_nothing_heard_is_reported_as_no_targets(at: Any) -> None:
    """Shortly after a start the buffer is empty: say so, search nothing."""
    resolver = _new_resolver()

    report = await resolver.async_recover_beacon_clock(_identity())

    assert report == {
        "result": RESULT_NO_TARGETS,
        "targets": 0,
        "listen_seconds": 0,
        "expected_basis": "pair_date",
        "expected_counter": _aligned(NOW - PAIR_DATE),
    }
    assert resolver._clock_anchors == {}


@pytest.mark.asyncio
async def test_aged_targets_do_not_count(at: Any) -> None:
    """What was heard more than 45 minutes ago is no target any more."""
    resolver = _new_resolver()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))

    at(NOW + 46 * 60)
    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_NO_TARGETS
    assert report["targets"] == 0


@pytest.mark.asyncio
async def test_listening_collects_targets_before_the_search(at: Any) -> None:
    """``listen_seconds`` waits, and what arrives meanwhile is searched."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    eid = _tracker_eid(NOW)
    slept: list[float] = []

    async def _sleep(seconds: float) -> None:
        slept.append(seconds)
        assert _hear(resolver, eid) is None  # heard while listening

    with patch.object(resolver_module.asyncio, "sleep", _sleep):
        report = await resolver.async_recover_beacon_clock(
            _identity(), listen_seconds=120
        )

    assert slept == [120]
    assert report["result"] == RESULT_MATCH
    assert report["listen_seconds"] == 120
    assert report["targets"] == 1


@pytest.mark.asyncio
async def test_foreign_advertisements_give_no_match_and_no_anchor(at: Any) -> None:
    """Only other trackers were heard: the whole range is searched in vain."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    assert _hear(resolver, _tracker_eid(NOW, eik=OTHER_EIK)) is None

    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_NO_MATCH
    assert report["targets"] == 1
    assert report["searched_to"] == 0
    assert "counter" not in report
    assert "anchor_stored" not in report
    assert resolver._clock_anchors == {}
    # The foreign EID stays a target for the next device that is searched.
    assert len(resolver._unresolved_eids) == 1


@pytest.mark.parametrize("key", [None, b"", b"\x01" * 16, "not-a-key"])
@pytest.mark.asyncio
async def test_missing_identity_key_is_reported(at: Any, key: Any) -> None:
    """Without a 32-byte identity key there is nothing to derive EIDs from."""
    resolver = _new_resolver()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))

    report = await resolver.async_recover_beacon_clock(_identity(identity_key=key))

    assert report == {"result": CLOCK_RECOVERY_NO_EIK}


@pytest.mark.parametrize(
    "dates",
    [
        {"pair_date": None, "secrets_creation_date": None},
        {"pair_date": 0, "secrets_creation_date": 0},
        {"pair_date": NOW + DAY, "secrets_creation_date": None},
    ],
)
@pytest.mark.asyncio
async def test_missing_provisioning_date_is_reported(
    at: Any, dates: dict[str, Any]
) -> None:
    """Without a date in the past the search has no range."""
    resolver = _new_resolver()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))

    report = await resolver.async_recover_beacon_clock(_identity(**dates))

    assert report == {"result": CLOCK_RECOVERY_NO_PAIR_DATE}


@pytest.mark.asyncio
async def test_second_search_is_refused_while_one_runs(at: Any) -> None:
    """One search at a time; the second caller is told at once."""
    resolver = _new_resolver()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))
    release = asyncio.Event()
    started = asyncio.Event()

    async def _slow_job(target: Any, *args: Any) -> Any:
        started.set()
        await release.wait()
        return target(*args)

    resolver.hass.async_add_executor_job = _slow_job  # type: ignore[method-assign]
    first = asyncio.create_task(resolver.async_recover_beacon_clock(_identity()))
    await started.wait()

    assert await resolver.async_recover_beacon_clock(_identity()) == {
        "result": CLOCK_RECOVERY_BUSY
    }

    release.set()
    assert (await first)["result"] == RESULT_MATCH
    # The lock is free again.
    assert (await resolver.async_recover_beacon_clock(_identity()))[
        "result"
    ] == RESULT_NO_TARGETS


@pytest.mark.asyncio
async def test_cancelling_the_caller_stops_the_search_thread(at: Any) -> None:
    """The executor thread cannot be cancelled; the stop flag ends it."""
    resolver = _new_resolver()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))
    seen: dict[str, Any] = {}

    async def _cancelled_job(target: Any, *args: Any) -> Any:
        seen["stop"] = target.keywords["stop"]
        raise asyncio.CancelledError

    resolver.hass.async_add_executor_job = _cancelled_job  # type: ignore[method-assign]

    with pytest.raises(asyncio.CancelledError):
        await resolver.async_recover_beacon_clock(_identity())

    assert seen["stop"].is_set()
    assert resolver._clock_anchors == {}
    assert not resolver._clock_search_lock.locked()


# ---------------------------------------------------------------------------
# What is remembered as a target
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_only_unmatched_advertisements_become_targets(at: Any) -> None:
    """A resolved advertisement is no target; an unresolved one is, once."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    on_time = generate_eid_variant(EIK, _aligned(NOW - PAIR_DATE), LEGACY)

    assert _hear(resolver, on_time) is not None
    assert len(resolver._unresolved_eids) == 0

    shifted = _tracker_eid(NOW)
    assert _hear(resolver, shifted) is None
    assert _hear(resolver, shifted) is None
    assert resolver._unresolved_eids.targets(float(NOW)) == {shifted: float(NOW)}


@pytest.mark.asyncio
async def test_stop_forgets_targets_and_keeps_the_stored_anchors(at: Any) -> None:
    """Unloading clears memory; the anchor file is left for the next start."""
    store = _Store([_anchor().to_dict()])
    resolver = _new_resolver(anchor_store=store)
    await resolver._async_load_clock_anchors()
    resolver._unresolved_eids.note(_tracker_eid(NOW), float(NOW))

    resolver.stop()

    assert len(resolver._unresolved_eids) == 0
    assert resolver._clock_anchors == {}
    assert store.payload == [_anchor().to_dict()]
    assert store.saves == 0


# ---------------------------------------------------------------------------
# Anchor windows
# ---------------------------------------------------------------------------


def _work_item(
    resolver: GoogleFindMyEIDResolver, identity: DeviceIdentity | None = None
) -> WorkItem:
    items = resolver._collect_work_items([identity or _identity()], now_unix=NOW)
    assert len(items) == 1
    return items[0]


def _relative_windows(
    resolver: GoogleFindMyEIDResolver, item: WorkItem
) -> tuple[dict[str, Any], bool]:
    params = resolver._build_rotation_params()
    specs, invalid_hint = resolver._compute_relative_windows(
        item,
        now_unix=NOW,
        params=params,
        min_relative_window=params.min_relative_window,
        allow_unix_basis=True,
    )
    return {spec.time_basis: spec for spec in specs}, invalid_hint


def test_anchor_adds_windows_beside_the_pairing_date() -> None:
    """The learned clock is one more basis; the pairing date keeps its own."""
    resolver = _new_resolver()
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    by_basis, invalid_hint = _relative_windows(resolver, _work_item(resolver))

    assert invalid_hint is False
    assert set(by_basis) == {"pair_date", CLOCK_ANCHOR_TIME_BASIS}
    anchor_spec = by_basis[CLOCK_ANCHOR_TIME_BASIS]
    assert anchor_spec.candidate_value == NOW - _anchor().epoch
    timestamps = [window.timestamp for window in anchor_spec.windows]
    assert _tracker_counter(NOW) in timestamps
    assert len(timestamps) == len(by_basis["pair_date"].windows)
    assert all(w.time_basis == CLOCK_ANCHOR_TIME_BASIS for w in anchor_spec.windows)


def test_no_anchor_means_no_anchor_windows() -> None:
    """A device without a learned clock is built exactly as before."""
    resolver = _new_resolver()

    item = _work_item(resolver)
    by_basis, invalid_hint = _relative_windows(resolver, item)

    assert item.clock_anchor_epoch is None
    assert invalid_hint is False
    assert set(by_basis) == {"pair_date"}


def test_basis_hint_without_an_anchor_is_invalid() -> None:
    """A lock that names the anchor basis after the anchor is gone is stale.

    The hint is reported as invalid, which makes the refresh forget it, and
    every remaining basis is built instead of none.
    """
    resolver = _new_resolver()
    resolver._known_timebases[REGISTRY_ID] = CLOCK_ANCHOR_TIME_BASIS

    item = _work_item(resolver)
    by_basis, invalid_hint = _relative_windows(resolver, item)

    assert item.basis_hint == CLOCK_ANCHOR_TIME_BASIS
    assert invalid_hint is True
    assert set(by_basis) == {"pair_date"}


def test_anchor_changes_the_build_signature() -> None:
    """Storing an anchor must not be swallowed by the refresh skip guard."""
    resolver = _new_resolver()
    params = resolver._build_rotation_params()
    before = resolver._build_signature(
        [_work_item(resolver)], now_unix=NOW, params=params
    )

    resolver._clock_anchors[REGISTRY_ID] = _anchor()
    after = resolver._build_signature(
        [_work_item(resolver)], now_unix=NOW, params=params
    )

    assert before != after


# ---------------------------------------------------------------------------
# When an anchor is dropped
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_anchor_is_dropped_when_the_identity_key_changes() -> None:
    """Another key yields other EIDs; the learned clock says nothing about it."""
    store = _Store()
    resolver = _new_resolver(anchor_store=store)
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    item = _work_item(resolver, _identity(identity_key=OTHER_EIK))

    assert item.clock_anchor_epoch is None
    assert resolver._clock_anchors == {}
    await resolver.hass.drain()  # type: ignore[attr-defined]
    assert store.payload == []


@pytest.mark.asyncio
async def test_anchor_is_dropped_when_the_pairing_date_changes() -> None:
    """Provisioned again: the tracker's clock started anew."""
    store = _Store()
    resolver = _new_resolver(anchor_store=store)
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    item = _work_item(resolver, _identity(pair_date=PAIR_DATE + 30 * DAY))

    assert item.clock_anchor_epoch is None
    assert resolver._clock_anchors == {}
    await resolver.hass.drain()  # type: ignore[attr-defined]
    assert store.payload == []


@pytest.mark.parametrize(
    ("stored_pair_date", "reported_pair_date"),
    [(PAIR_DATE, PAIR_DATE), (PAIR_DATE, None), (None, PAIR_DATE), (None, None)],
)
def test_anchor_is_kept_while_nothing_contradicts_it(
    stored_pair_date: int | None, reported_pair_date: int | None
) -> None:
    """Same key, and no two pairing dates that differ: the anchor stays."""
    resolver = _new_resolver()
    resolver._clock_anchors[REGISTRY_ID] = _anchor(pair_date=stored_pair_date)

    item = _work_item(
        resolver,
        _identity(pair_date=reported_pair_date, secrets_creation_date=PAIR_DATE),
    )

    assert item.clock_anchor_epoch == _anchor().epoch
    assert REGISTRY_ID in resolver._clock_anchors
    assert resolver.hass.pending == []  # type: ignore[attr-defined]


def test_resetting_the_device_offset_keeps_the_anchor() -> None:
    """The coordinator resets offsets on every identity difference.

    That includes the first report after a restart, so the reset is no
    evidence of a new key; the fingerprint check on the next refresh is.
    """
    resolver = _new_resolver()
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    resolver.reset_device_offset(REGISTRY_ID)

    assert resolver._clock_anchors == {REGISTRY_ID: _anchor()}


class _Registry:
    """Device registry double that knows a fixed set of device ids."""

    def __init__(self, known: set[str]) -> None:
        self._known = known

    def async_get(self, device_id: str) -> object | None:
        return object() if device_id in self._known else None


@pytest.mark.asyncio
async def test_anchor_of_a_removed_device_is_dropped_on_refresh(
    at: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device the registry no longer knows is gone for good."""
    store = _Store()
    resolver = _new_resolver(anchor_store=store)
    resolver._clock_anchors[REGISTRY_ID] = _anchor()
    resolver._clock_anchors["reg-gone"] = _anchor(device_id="reg-gone")
    monkeypatch.setattr(
        resolver_module.dr, "async_get", lambda _hass: _Registry({REGISTRY_ID})
    )

    await resolver.async_refresh(wait=True)

    assert set(resolver._clock_anchors) == {REGISTRY_ID}
    await resolver.hass.drain()  # type: ignore[attr-defined]
    assert store.payload == [_anchor().to_dict()]


@pytest.mark.asyncio
async def test_anchor_of_an_absent_device_is_kept(
    at: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing from one refresh (entry unloaded, key not readable) is not gone."""
    resolver = _new_resolver(identities=[])
    resolver._clock_anchors[REGISTRY_ID] = _anchor()
    monkeypatch.setattr(
        resolver_module.dr, "async_get", lambda _hass: _Registry({REGISTRY_ID})
    )

    await resolver.async_refresh(wait=True)

    assert set(resolver._clock_anchors) == {REGISTRY_ID}
    assert resolver.hass.pending == []  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_anchors_are_kept_when_the_registry_cannot_be_read(
    at: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No device registry to ask: nothing can be judged, nothing is dropped."""
    resolver = _new_resolver(identities=[])
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    def _no_registry(_hass: Any) -> Any:
        raise KeyError("device_registry")

    monkeypatch.setattr(resolver_module.dr, "async_get", _no_registry)

    await resolver.async_refresh(wait=True)

    assert set(resolver._clock_anchors) == {REGISTRY_ID}


@pytest.mark.asyncio
async def test_later_search_replaces_the_anchor(at: Any) -> None:
    """Another battery change: a new search finds the new clock and stores it."""
    resolver = _new_resolver()
    await resolver.async_refresh(wait=True)
    assert _hear(resolver, _tracker_eid(NOW)) is None
    assert (await resolver.async_recover_beacon_clock(_identity()))[
        "result"
    ] == RESULT_MATCH
    first_epoch = resolver._clock_anchors[REGISTRY_ID].epoch

    # Ten days on the clock has fallen another two days behind.
    at(NOW + 10 * DAY)
    await resolver.async_refresh(wait=True)
    new_lag = LAG + 2 * DAY
    assert _hear(resolver, _tracker_eid(NOW + 10 * DAY, lag=new_lag)) is None

    report = await resolver.async_recover_beacon_clock(_identity())

    assert report["result"] == RESULT_MATCH
    assert report["resolvable_now"] is True
    second_epoch = resolver._clock_anchors[REGISTRY_ID].epoch
    assert second_epoch - first_epoch == pytest.approx(2 * DAY, abs=ROTATION_PERIOD)


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_anchors_load_from_storage_and_skip_unusable_records() -> None:
    """Good records are loaded; a damaged one costs only itself."""
    good = _anchor()
    other = _anchor(device_id="reg-other", pair_date=None)
    store = _Store(
        [good.to_dict(), {"device_id": "reg-bad"}, "junk", None, other.to_dict()]
    )
    resolver = _new_resolver(anchor_store=store)

    await resolver._async_load_clock_anchors()

    assert resolver._clock_anchors == {REGISTRY_ID: good, "reg-other": other}


@pytest.mark.parametrize("payload", [None, {}, "anchors", 7])
@pytest.mark.asyncio
async def test_missing_or_foreign_anchor_file_loads_as_empty(payload: Any) -> None:
    """No file yet, or one of another shape: start without anchors."""
    resolver = _new_resolver(anchor_store=_Store(payload))

    await resolver._async_load_clock_anchors()

    assert resolver._clock_anchors == {}


@pytest.mark.asyncio
async def test_stored_anchor_holds_a_fingerprint_not_the_key(at: Any) -> None:
    """The anchor file must not become a second place the key is kept."""
    store = _Store()
    resolver = _new_resolver(anchor_store=store)
    await resolver.async_refresh(wait=True)
    assert _hear(resolver, _tracker_eid(NOW)) is None
    await resolver.async_recover_beacon_clock(_identity())
    await resolver.hass.drain()  # type: ignore[attr-defined]

    assert store.payload == [resolver._clock_anchors[REGISTRY_ID].to_dict()]
    stored = repr(store.payload)
    assert EIK.hex() not in stored
    assert _tracker_eid(NOW).hex() not in stored
    assert store.payload[0]["key_fingerprint"] == _anchor_fingerprint(EIK)
    assert len(store.payload[0]["key_fingerprint"]) == 32
    assert store.payload[0]["key_fingerprint"] not in EIK.hex()


def test_resolver_without_an_anchor_store_schedules_nothing() -> None:
    """Test doubles built without a store must not fail on a drop."""
    resolver = _new_resolver()
    del resolver._anchor_store
    resolver._clock_anchors[REGISTRY_ID] = _anchor()

    assert resolver._drop_clock_anchor(REGISTRY_ID, reason="test") is True

    assert resolver._clock_anchors == {}
    assert resolver.hass.pending == []  # type: ignore[attr-defined]
