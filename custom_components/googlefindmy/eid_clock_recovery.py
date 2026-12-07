# custom_components/googlefindmy/eid_clock_recovery.py
"""Recover the beacon clock of a tracker whose counter left the expected window.

The resolver derives the EID counter of a tracker from its pairing date and
scans a few rotation periods around that expectation. A tracker whose clock
fell behind (a battery change: the clock continues from the last value it
stored, or from zero if it stores none) advertises EIDs of a counter far
outside that window and is never matched, although its identity key is right.

The Find Hub Network Accessory Specification (v1.3, section "Recovery from
power loss") recommends that a Provider stores its clock at least once per day
and resumes from the stored value, and it expects resolvers to cover "this
type of power loss recovery". It defines an operation to read the clock, none
to set it, so the offset stays until the tracker is provisioned again.

This module holds the three pieces the resolver needs for that case, all free
of resolver state so that the search can run in an executor thread:

* :class:`UnresolvedEidBuffer` remembers, in memory only, the EIDs that were
  heard and matched no device. They are the targets of a search.
* :func:`search_clock_counter` walks the rotation-aligned counters of one
  identity key, newest first, and reports the counter that yields a target.
* :class:`ClockAnchor` is the persisted result: the wall-clock time at which
  the tracker's counter was zero. The resolver treats it as one more anchor
  next to the pairing date.

Privacy (root ``AGENTS.md``, section 5): an EID that did not resolve belongs
to somebody else's tracker until proven otherwise. The buffer therefore never
leaves memory, and nothing in this module logs an EID or a key.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from .FMDNCrypto.eid_generator import (
    FHNA_COUNTER_MASK,
    LEGACY_EID_LENGTH,
    MODERN_EID_LENGTH,
    ROTATION_PERIOD,
    EidVariant,
    _serialize_variant,
    build_table10_prf_input,
    prf_aes_256_ecb,
)

# Upper bound of remembered unresolved EIDs. A neighbourhood with many foreign
# trackers produces a few new EIDs per rotation period; the bound keeps the
# buffer small whatever the surroundings look like.
UNRESOLVED_MAX_ENTRIES: Final = 512

# An unresolved EID older than this is dropped. Two rotation periods (2048 s)
# plus the rotation jitter (up to 204 s) fit, so an EID heard shortly before a
# rotation is still a target shortly after the next one.
UNRESOLVED_MAX_AGE_S: Final = 45 * 60

# How far past the expected counter a search starts. A clock cannot run ahead
# of the pairing date by more than its drift, so one day is ample; the bulk of
# the search lies behind the expectation.
SEARCH_AHEAD_S: Final = 24 * 60 * 60

# Wall-clock limit of one search. At the measured rate (about 3 000 counters
# per second for all variants, less on a loaded host) this covers decades of
# rotation windows, so the limit is a guard, not a planning figure.
SEARCH_TIME_BUDGET_S: Final = 300.0

# The stop flag and the time budget are checked once per this many counters.
_CHECK_EVERY: Final = 256

# A matched counter is the start of a rotation window. The tracker's clock at
# the sighting lies in that window or, because the rotation is delayed by 1 to
# 204 s, shortly behind it. Half a period is the centre of that range and
# keeps the anchor within about one rotation period of the truth.
_ANCHOR_CENTRE_S: Final = ROTATION_PERIOD // 2

# Results of a search (``ClockSearchResult.result``).
RESULT_MATCH: Final = "match"
RESULT_NO_MATCH: Final = "no_match"
RESULT_NO_TARGETS: Final = "no_targets"
RESULT_TIME_BUDGET_EXHAUSTED: Final = "time_budget_exhausted"
RESULT_CANCELLED: Final = "cancelled"

# The P-256 variants come in pairs that share one scalar multiplication: the
# 20-byte form is the 32-byte x coordinate cut to 20 bytes (see the comment on
# the ``*_X20_TRUNC_*`` members of ``EidVariant``). Computing the long form
# once per pair halves the P-256 work of a search. Specification variants come
# first, as in the resolver's ``_unlocked_variants``.
_P256_PAIRS: Final[tuple[tuple[EidVariant, EidVariant], ...]] = (
    (EidVariant.SPEC_P256_X32_BE, EidVariant.SPEC_P256_X20_TRUNC_BE),
    (EidVariant.MODERN_P256_X32_BE, EidVariant.MODERN_P256_X20_TRUNC_BE),
    (EidVariant.MODERN_P256_X32_LE_SCALAR, EidVariant.MODERN_P256_X20_TRUNC_LE),
)


class UnresolvedEidBuffer:
    """Bounded, in-memory record of EIDs that matched no device.

    Maps each EID to the wall-clock time of its newest sighting. Entries leave
    by age (:data:`UNRESOLVED_MAX_AGE_S`) or, when the buffer is full, oldest
    sighting first. The buffer is written on the event loop only; a search
    receives a snapshot (:meth:`targets`), never the buffer itself.
    """

    __slots__ = ("_entries", "_max_age", "_max_entries")

    def __init__(
        self,
        *,
        max_entries: int = UNRESOLVED_MAX_ENTRIES,
        max_age: float = UNRESOLVED_MAX_AGE_S,
    ) -> None:
        """Create an empty buffer with the given bounds."""
        self._entries: OrderedDict[bytes, float] = OrderedDict()
        self._max_entries = max_entries
        self._max_age = max_age

    def note(self, eid: bytes, observed_at: float) -> None:
        """Record a sighting of ``eid`` at wall-clock time ``observed_at``.

        Sightings do not arrive in order (Home Assistant replays its
        advertisement history), so an older sighting never replaces a newer
        one. Only the two EID lengths the protocol knows are kept.
        """
        if len(eid) not in (LEGACY_EID_LENGTH, MODERN_EID_LENGTH):
            return
        previous = self._entries.get(eid)
        if previous is not None and previous >= observed_at:
            return
        self._entries[eid] = observed_at
        self._entries.move_to_end(eid)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def targets(self, now: float) -> dict[bytes, float]:
        """Return a snapshot ``{eid: newest sighting}`` and drop aged entries."""
        horizon = now - self._max_age
        for eid in [eid for eid, seen in self._entries.items() if seen < horizon]:
            del self._entries[eid]
        return dict(self._entries)

    def discard(self, eid: bytes) -> None:
        """Forget ``eid``, for example once it has been attributed to a device."""
        self._entries.pop(eid, None)

    def clear(self) -> None:
        """Forget every entry."""
        self._entries.clear()

    def __len__(self) -> int:
        """Return the number of remembered EIDs, aged ones included."""
        return len(self._entries)


@dataclass(slots=True, frozen=True)
class ClockAnchor:
    """Persisted beacon clock of one tracker, learned by a search.

    Attributes:
        device_id: Home Assistant device registry id of the tracker.
        epoch: Wall-clock time (Unix seconds) at which the tracker's counter
            was zero. ``now - epoch`` is the counter the tracker uses now, to
            within about one rotation period.
        pair_date: The pairing date the device reported when the anchor was
            learned, ``None`` if it reported none. A different pairing date
            means the tracker was provisioned again, which restarts its clock.
        key_fingerprint: One-way fingerprint (hex) of the identity key the
            match was found under. Another key yields other EIDs, so the
            anchor says nothing about it.
        variant: ``EidVariant`` value of the matching derivation; diagnostic.
        counter: The rotation-aligned counter that matched; diagnostic.
        learned_at: Wall-clock time of the sighting the match is based on.
    """

    device_id: str
    epoch: int
    pair_date: int | None
    key_fingerprint: str = field(repr=False)
    variant: str
    counter: int
    learned_at: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the anchor for storage."""
        return {
            "device_id": self.device_id,
            "epoch": self.epoch,
            "pair_date": self.pair_date,
            "key_fingerprint": self.key_fingerprint,
            "variant": self.variant,
            "counter": self.counter,
            "learned_at": self.learned_at,
        }

    @classmethod
    def from_dict(cls, payload: object) -> ClockAnchor | None:
        """Deserialize a stored anchor, or return ``None`` if it is unusable.

        Storage is read back after restarts and version changes, so every
        field is checked; a record that fails a check is dropped instead of
        being repaired, because a wrong anchor only costs lookup windows that
        never match, while a guessed one could hide that.
        """
        if not isinstance(payload, Mapping):
            return None
        device_id = payload.get("device_id")
        fingerprint = payload.get("key_fingerprint")
        variant = payload.get("variant")
        epoch = _plain_int(payload.get("epoch"))
        counter = _plain_int(payload.get("counter"))
        learned_at = _plain_int(payload.get("learned_at"))
        if (
            not isinstance(device_id, str)
            or not device_id
            or not isinstance(fingerprint, str)
            or not fingerprint
            or not isinstance(variant, str)
            or epoch is None
            or counter is None
            or learned_at is None
            or not 0 <= counter <= FHNA_COUNTER_MASK
        ):
            return None
        return cls(
            device_id=device_id,
            epoch=epoch,
            pair_date=_plain_int(payload.get("pair_date")),
            key_fingerprint=fingerprint,
            variant=variant,
            counter=counter,
            learned_at=learned_at,
        )


def _plain_int(value: object) -> int | None:
    """Return ``value`` if it is an ``int`` and not a ``bool``, else ``None``."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def anchor_epoch(observed_at: float, counter: int) -> int:
    """Return the wall-clock time at which the tracker's counter was zero.

    ``counter`` is the rotation-aligned counter of an EID sighted at
    ``observed_at``. The clock at the sighting is taken as the centre of the
    range the window allows (see :data:`_ANCHOR_CENTRE_S`).
    """
    return int(observed_at) - counter - _ANCHOR_CENTRE_S


@dataclass(slots=True, frozen=True)
class ClockSearchResult:
    """Outcome of :func:`search_clock_counter`.

    ``matched_eid`` is the target that matched, as it was heard. It is needed
    to look up the sighting time and must not reach a log or a response;
    :meth:`as_report` leaves it out.
    """

    result: str
    counters_checked: int
    duration_s: float
    searched_from: int | None
    searched_to: int | None
    variants: int
    counter: int | None = None
    variant: EidVariant | None = None
    is_reversed: bool = False
    matched_eid: bytes | None = field(default=None, repr=False)

    def as_report(self) -> dict[str, Any]:
        """Return the fields that may be shown: no EID, no key material."""
        report: dict[str, Any] = {
            "result": self.result,
            "counters_checked": self.counters_checked,
            "searched_from": self.searched_from,
            "searched_to": self.searched_to,
            "variants": self.variants,
            "duration_s": self.duration_s,
        }
        if self.result == RESULT_MATCH and self.variant is not None:
            report["variant"] = self.variant.value
            report["reversed"] = self.is_reversed
            report["counter"] = self.counter
        return report


def _wanted_lookup(targets: Collection[bytes]) -> dict[bytes, tuple[bytes, bool]]:
    """Map every derivable byte string to ``(target as heard, reversed)``.

    Some trackers advertise the EID with its bytes reversed. A derived EID is
    therefore compared with each target as heard and with each target turned
    round; the forward reading wins if both exist.
    """
    wanted: dict[bytes, tuple[bytes, bool]] = {
        target: (target, False) for target in targets
    }
    for target in targets:
        wanted.setdefault(target[::-1], (target, True))
    return wanted


def search_clock_counter(  # noqa: PLR0913 - keyword-only tuning knobs
    eik: bytes,
    targets: Collection[bytes],
    *,
    upper: int,
    lower: int = 0,
    stop: threading.Event | None = None,
    time_budget: float = SEARCH_TIME_BUDGET_S,
    now: Callable[[], float] = time.monotonic,
) -> ClockSearchResult:
    """Find the rotation-aligned counter under which ``eik`` yields a target.

    Walks the counters from ``upper`` down to ``lower`` in steps of one
    rotation period. Newest first, because the likely case is a clock that
    fell a few hours or days behind; a clock that restarted at zero is found
    last. Per counter the pseudorandom block is computed once and serialized
    for every variant that can produce a target of the lengths at hand.

    Pure and synchronous: it reads no resolver state and is meant to run in
    an executor thread. ``stop`` ends it within :data:`_CHECK_EVERY` counters
    when the caller is cancelled.

    Args:
        eik: The 32-byte ephemeral identity key of the tracker.
        targets: EIDs that were heard and matched no device (20 or 32 bytes).
        upper: Highest counter to try; aligned down to a rotation boundary.
        lower: Lowest counter to try; the window containing it is included.
        stop: Optional flag that cancels the search.
        time_budget: Wall-clock limit in seconds.
        now: Monotonic clock, injectable for tests.

    Returns:
        The outcome; ``result`` is one of the ``RESULT_*`` constants.

    Raises:
        ValueError: If ``eik`` does not have the length of an identity key.
    """
    started = now()
    lengths = {len(target) for target in targets}
    want_20 = LEGACY_EID_LENGTH in lengths
    want_32 = MODERN_EID_LENGTH in lengths
    variants = (4 if want_20 else 0) + (3 if want_32 else 0)

    first = min(max(upper, 0), FHNA_COUNTER_MASK)
    first -= first % ROTATION_PERIOD
    last = max(lower, 0)
    last -= last % ROTATION_PERIOD

    if not (want_20 or want_32) or first < last:
        return ClockSearchResult(
            result=RESULT_NO_TARGETS if not variants else RESULT_NO_MATCH,
            counters_checked=0,
            duration_s=0.0,
            searched_from=None,
            searched_to=None,
            variants=variants,
        )

    wanted = _wanted_lookup(targets)
    checked = 0
    reached: int | None = None
    result = RESULT_NO_MATCH

    def _outcome(
        counter: int | None = None,
        variant: EidVariant | None = None,
        hit: tuple[bytes, bool] | None = None,
    ) -> ClockSearchResult:
        return ClockSearchResult(
            result=RESULT_MATCH if hit is not None else result,
            counters_checked=checked,
            duration_s=round(now() - started, 1),
            searched_from=first,
            searched_to=reached,
            variants=variants,
            counter=counter,
            variant=variant,
            is_reversed=hit[1] if hit is not None else False,
            matched_eid=hit[0] if hit is not None else None,
        )

    for counter in range(first, last - 1, -ROTATION_PERIOD):
        if checked % _CHECK_EVERY == 0:
            if stop is not None and stop.is_set():
                result = RESULT_CANCELLED
                break
            if now() - started > time_budget:
                result = RESULT_TIME_BUDGET_EXHAUSTED
                break
        checked += 1
        reached = counter
        block = prf_aes_256_ecb(eik, build_table10_prf_input(counter))

        if want_20:
            legacy = EidVariant.LEGACY_SECP160R1_X20_BE
            hit = wanted.get(_serialize_variant(block, legacy))
            if hit is not None:
                return _outcome(counter, legacy, hit)
        for long_variant, short_variant in _P256_PAIRS:
            x_coordinate = _serialize_variant(block, long_variant)
            if want_32:
                hit = wanted.get(x_coordinate)
                if hit is not None:
                    return _outcome(counter, long_variant, hit)
            if want_20:
                hit = wanted.get(x_coordinate[:LEGACY_EID_LENGTH])
                if hit is not None:
                    return _outcome(counter, short_variant, hit)

    return _outcome()
