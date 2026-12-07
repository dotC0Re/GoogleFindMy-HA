# tests/test_eid_clock_recovery.py
"""Pure parts of the beacon clock recovery: search, buffer, anchor record."""

from __future__ import annotations

import threading

import pytest

from custom_components.googlefindmy.eid_clock_recovery import (
    RESULT_CANCELLED,
    RESULT_MATCH,
    RESULT_NO_MATCH,
    RESULT_NO_TARGETS,
    RESULT_TIME_BUDGET_EXHAUSTED,
    ClockAnchor,
    ClockSearchResult,
    UnresolvedEidBuffer,
    anchor_epoch,
    search_clock_counter,
)
from custom_components.googlefindmy.FMDNCrypto.eid_generator import (
    FHNA_COUNTER_MASK,
    LEGACY_EID_LENGTH,
    MODERN_EID_LENGTH,
    ROTATION_PERIOD,
    EidVariant,
    generate_eid_variant,
)

EIK = bytes(range(32))
OTHER_EIK = bytes(range(1, 33))
LEGACY = EidVariant.LEGACY_SECP160R1_X20_BE

# A clock that fell 40 rotation periods behind a search that starts at 100.
UPPER = 100 * ROTATION_PERIOD
BEHIND = 60 * ROTATION_PERIOD


def _eid(counter: int, variant: EidVariant = LEGACY, eik: bytes = EIK) -> bytes:
    """Return the EID the reference generator derives."""
    return generate_eid_variant(eik, counter, variant)


# ---------------------------------------------------------------------------
# search_clock_counter
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("variant", list(EidVariant))
def test_search_finds_every_variant_the_generator_knows(variant: EidVariant) -> None:
    """The search agrees with ``generate_eid_variant`` for each variant.

    Parametrized over the enum, so a variant added to the generator without
    the search learning it fails here. The reported variant need not be the
    one the target was built with (two derivations may share their bytes),
    but it must reproduce the target at the reported counter.
    """
    target = _eid(BEHIND, variant)

    outcome = search_clock_counter(EIK, {target}, upper=UPPER)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == BEHIND
    assert outcome.variant is not None
    assert _eid(outcome.counter, outcome.variant) == target
    assert outcome.matched_eid == target
    assert outcome.is_reversed is False
    assert outcome.searched_from == UPPER
    assert outcome.searched_to == BEHIND
    assert outcome.counters_checked == 41


def test_search_reaches_counter_zero() -> None:
    """A clock that restarted at zero is the last counter tried, and found."""
    outcome = search_clock_counter(EIK, {_eid(0)}, upper=UPPER)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == 0
    assert outcome.searched_to == 0
    assert outcome.counters_checked == 101


def test_search_starts_at_the_aligned_upper_bound() -> None:
    """An unaligned ``upper`` is cut to its rotation boundary, which is tried."""
    outcome = search_clock_counter(EIK, {_eid(UPPER)}, upper=UPPER + 700)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == UPPER
    assert outcome.counters_checked == 1


def test_search_includes_the_window_of_the_lower_bound() -> None:
    """``lower`` names a counter; the window that contains it is searched."""
    target = _eid(BEHIND)

    inside = search_clock_counter(EIK, {target}, upper=UPPER, lower=BEHIND + 500)
    outside = search_clock_counter(
        EIK, {target}, upper=UPPER, lower=BEHIND + ROTATION_PERIOD
    )

    assert inside.result == RESULT_MATCH
    assert outside.result == RESULT_NO_MATCH
    assert outside.searched_to == BEHIND + ROTATION_PERIOD


def test_search_matches_a_reversed_advertisement() -> None:
    """A target heard with its bytes reversed matches and says so."""
    heard = _eid(BEHIND)[::-1]

    outcome = search_clock_counter(EIK, {heard}, upper=UPPER)

    assert outcome.result == RESULT_MATCH
    assert outcome.is_reversed is True
    assert outcome.matched_eid == heard
    assert outcome.as_report()["reversed"] is True


def test_search_picks_the_own_eid_among_foreign_targets() -> None:
    """Targets of other keys cost nothing and never match."""
    own = _eid(BEHIND)
    foreign = {_eid(counter, eik=OTHER_EIK) for counter in range(0, UPPER, 4096)}

    outcome = search_clock_counter(EIK, foreign | {own}, upper=UPPER)

    assert outcome.result == RESULT_MATCH
    assert outcome.matched_eid == own


def test_search_reports_no_match_over_the_whole_range() -> None:
    """Only foreign targets: every counter down to zero is tried."""
    outcome = search_clock_counter(EIK, {_eid(BEHIND, eik=OTHER_EIK)}, upper=UPPER)

    assert outcome.result == RESULT_NO_MATCH
    assert outcome.counters_checked == 101
    assert outcome.searched_from == UPPER
    assert outcome.searched_to == 0
    assert outcome.counter is None
    assert outcome.variant is None
    assert outcome.matched_eid is None


def test_search_ignores_a_counter_past_the_range() -> None:
    """An EID of a counter above ``upper`` is not found."""
    outcome = search_clock_counter(
        EIK, {_eid(UPPER + ROTATION_PERIOD)}, upper=UPPER, lower=BEHIND
    )

    assert outcome.result == RESULT_NO_MATCH


@pytest.mark.parametrize(
    ("targets", "expected_variants"),
    [
        ({_eid(BEHIND)}, 4),
        ({_eid(BEHIND, EidVariant.SPEC_P256_X32_BE)}, 3),
        ({_eid(BEHIND), _eid(BEHIND, EidVariant.SPEC_P256_X32_BE)}, 7),
    ],
)
def test_search_tries_only_variants_of_the_lengths_heard(
    targets: set[bytes], expected_variants: int
) -> None:
    """20-byte targets need four derivations, 32-byte targets three."""
    outcome = search_clock_counter(EIK, targets, upper=UPPER)

    assert outcome.result == RESULT_MATCH
    assert outcome.variants == expected_variants


@pytest.mark.parametrize("targets", [set(), {b"\x01" * 8}, {b"\x01" * 21}])
def test_search_without_usable_targets_does_no_work(targets: set[bytes]) -> None:
    """Nothing of an EID length to compare with: no counter is derived."""
    outcome = search_clock_counter(EIK, targets, upper=UPPER)

    assert outcome.result == RESULT_NO_TARGETS
    assert outcome.counters_checked == 0
    assert outcome.searched_from is None
    assert outcome.searched_to is None


def test_search_with_an_empty_range_does_no_work() -> None:
    """``upper`` below ``lower`` is an empty range, not an error."""
    outcome = search_clock_counter(EIK, {_eid(0)}, upper=0, lower=UPPER)

    assert outcome.result == RESULT_NO_MATCH
    assert outcome.counters_checked == 0


def test_search_clamps_the_upper_bound_to_the_counter_width() -> None:
    """The counter is 32 bits wide; a larger ``upper`` starts at its top."""
    top = FHNA_COUNTER_MASK - FHNA_COUNTER_MASK % ROTATION_PERIOD

    outcome = search_clock_counter(
        EIK, {_eid(top)}, upper=FHNA_COUNTER_MASK + 5_000_000, lower=top
    )

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == top


def test_search_stops_on_the_stop_flag() -> None:
    """A set flag ends the search before the first counter."""
    stop = threading.Event()
    stop.set()

    outcome = search_clock_counter(EIK, {_eid(0)}, upper=UPPER, stop=stop)

    assert outcome.result == RESULT_CANCELLED
    assert outcome.counters_checked == 0
    assert outcome.matched_eid is None


def test_search_stops_when_the_time_budget_is_spent() -> None:
    """The budget is checked between batches and reported as such."""
    ticks = iter(range(0, 10_000, 10))

    outcome = search_clock_counter(
        EIK,
        {_eid(0)},
        upper=2_000 * ROTATION_PERIOD,
        time_budget=15.0,
        now=lambda: float(next(ticks)),
    )

    # Clock readings: start 0, first check 10 (within budget), second 20.
    assert outcome.result == RESULT_TIME_BUDGET_EXHAUSTED
    assert outcome.counters_checked == 256
    assert outcome.searched_from == 2_000 * ROTATION_PERIOD
    assert outcome.searched_to == (2_000 - 255) * ROTATION_PERIOD
    assert outcome.counter is None


@pytest.mark.parametrize("eik", [b"", b"\x00" * 16, b"\x00" * 33])
def test_search_rejects_a_key_of_the_wrong_length(eik: bytes) -> None:
    """A key that is no identity key is a caller error, not a miss."""
    with pytest.raises(ValueError, match="32 bytes"):
        search_clock_counter(eik, {_eid(0)}, upper=UPPER)


def test_search_result_shows_no_eid() -> None:
    """Neither the report nor the repr of an outcome carries the matched EID."""
    target = _eid(BEHIND)

    outcome = search_clock_counter(EIK, {target}, upper=UPPER)
    shown = f"{outcome.as_report()!r} {outcome!r}"

    assert outcome.matched_eid == target
    assert target.hex() not in shown
    assert repr(target) not in shown
    assert set(outcome.as_report()) == {
        "result",
        "counters_checked",
        "searched_from",
        "searched_to",
        "variants",
        "duration_s",
        "variant",
        "reversed",
        "counter",
    }


def test_report_of_a_miss_has_no_match_fields() -> None:
    """Without a match the report names no variant and no counter."""
    report = ClockSearchResult(
        result=RESULT_NO_MATCH,
        counters_checked=3,
        duration_s=0.1,
        searched_from=2048,
        searched_to=0,
        variants=4,
    ).as_report()

    assert report == {
        "result": RESULT_NO_MATCH,
        "counters_checked": 3,
        "searched_from": 2048,
        "searched_to": 0,
        "variants": 4,
        "duration_s": 0.1,
    }


# ---------------------------------------------------------------------------
# anchor_epoch
# ---------------------------------------------------------------------------


def test_anchor_epoch_centres_the_clock_in_its_window() -> None:
    """The counter at the sighting is taken as the middle of what it allows.

    An EID of counter ``c`` is on air while the tracker's clock is between
    ``c`` and ``c + 1024`` plus the rotation jitter, so the centre keeps the
    error of the anchor within about half a rotation period either way.
    """
    observed_at = 1_800_000_000.9

    epoch = anchor_epoch(observed_at, BEHIND)

    assert epoch == 1_800_000_000 - BEHIND - ROTATION_PERIOD // 2
    # Read back at the sighting, the anchor lands in the window that matched.
    clock_then = int(observed_at) - epoch
    assert clock_then - clock_then % ROTATION_PERIOD == BEHIND


# ---------------------------------------------------------------------------
# UnresolvedEidBuffer
# ---------------------------------------------------------------------------


def _legacy(index: int) -> bytes:
    return index.to_bytes(LEGACY_EID_LENGTH, "big")


def test_buffer_keeps_the_newest_sighting_of_each_eid() -> None:
    """Sightings arrive out of order; an older one never replaces a newer."""
    buffer = UnresolvedEidBuffer()

    buffer.note(_legacy(1), 100.0)
    buffer.note(_legacy(1), 300.0)
    buffer.note(_legacy(1), 200.0)

    assert buffer.targets(300.0) == {_legacy(1): 300.0}


def test_buffer_keeps_only_eid_lengths() -> None:
    """Only the two lengths the protocol knows are remembered."""
    buffer = UnresolvedEidBuffer()

    for length in (0, 8, 19, 21, 31, 33):
        buffer.note(b"\x07" * length, 10.0)
    buffer.note(b"\x07" * LEGACY_EID_LENGTH, 10.0)
    buffer.note(b"\x07" * MODERN_EID_LENGTH, 10.0)

    assert set(buffer.targets(10.0)) == {
        b"\x07" * LEGACY_EID_LENGTH,
        b"\x07" * MODERN_EID_LENGTH,
    }


def test_buffer_is_bounded_and_evicts_the_oldest_sighting_first() -> None:
    """A full buffer drops what was heard longest ago; a re-heard EID stays."""
    buffer = UnresolvedEidBuffer(max_entries=3)

    buffer.note(_legacy(1), 1.0)
    buffer.note(_legacy(2), 2.0)
    buffer.note(_legacy(3), 3.0)
    buffer.note(_legacy(1), 4.0)  # heard again: now the newest
    buffer.note(_legacy(4), 5.0)

    assert len(buffer) == 3
    assert set(buffer.targets(5.0)) == {_legacy(1), _legacy(3), _legacy(4)}


def test_buffer_drops_entries_by_age_when_read() -> None:
    """An entry older than the limit is no target and is forgotten."""
    buffer = UnresolvedEidBuffer(max_age=60.0)
    buffer.note(_legacy(1), 100.0)
    buffer.note(_legacy(2), 150.0)

    assert set(buffer.targets(160.0)) == {_legacy(1), _legacy(2)}
    assert set(buffer.targets(161.0)) == {_legacy(2)}
    assert len(buffer) == 1


def test_buffer_snapshot_is_independent() -> None:
    """A search works on a copy; later sightings do not reach it."""
    buffer = UnresolvedEidBuffer()
    buffer.note(_legacy(1), 1.0)

    snapshot = buffer.targets(1.0)
    buffer.note(_legacy(2), 2.0)

    assert set(snapshot) == {_legacy(1)}


def test_buffer_discard_and_clear() -> None:
    """Single entries and the whole buffer can be forgotten."""
    buffer = UnresolvedEidBuffer()
    buffer.note(_legacy(1), 1.0)
    buffer.note(_legacy(2), 1.0)

    buffer.discard(_legacy(1))
    buffer.discard(_legacy(9))  # unknown: no error
    assert set(buffer.targets(1.0)) == {_legacy(2)}

    buffer.clear()
    assert len(buffer) == 0


# ---------------------------------------------------------------------------
# ClockAnchor
# ---------------------------------------------------------------------------


def _anchor(**overrides: object) -> ClockAnchor:
    fields: dict[str, object] = {
        "device_id": "device-1",
        "epoch": 1_799_000_000,
        "pair_date": 1_700_000_000,
        "key_fingerprint": "ab" * 16,
        "variant": LEGACY.value,
        "counter": BEHIND,
        "learned_at": 1_800_000_000,
    }
    fields.update(overrides)
    return ClockAnchor(**fields)  # type: ignore[arg-type]


def test_anchor_round_trips_through_storage() -> None:
    """What is saved is what is loaded, with and without a pairing date."""
    for anchor in (_anchor(), _anchor(pair_date=None)):
        assert ClockAnchor.from_dict(anchor.to_dict()) == anchor


def test_anchor_repr_hides_the_key_fingerprint() -> None:
    """The fingerprint is derived from key material and stays out of reprs."""
    assert "ab" * 16 not in repr(_anchor())


@pytest.mark.parametrize(
    "payload",
    [
        None,
        "anchor",
        [],
        {},
        {**_anchor().to_dict(), "device_id": ""},
        {**_anchor().to_dict(), "device_id": 7},
        {**_anchor().to_dict(), "key_fingerprint": ""},
        {**_anchor().to_dict(), "key_fingerprint": None},
        {**_anchor().to_dict(), "variant": None},
        {**_anchor().to_dict(), "epoch": "1799000000"},
        {**_anchor().to_dict(), "epoch": True},
        {**_anchor().to_dict(), "epoch": 1.5},
        {**_anchor().to_dict(), "counter": None},
        {**_anchor().to_dict(), "counter": -1},
        {**_anchor().to_dict(), "counter": FHNA_COUNTER_MASK + 1},
        {**_anchor().to_dict(), "learned_at": None},
    ],
)
def test_anchor_rejects_an_unusable_record(payload: object) -> None:
    """A stored record that fails a check is dropped, not repaired."""
    assert ClockAnchor.from_dict(payload) is None


def test_anchor_tolerates_an_unusable_pairing_date() -> None:
    """The pairing date is optional; a malformed one loads as absent."""
    loaded = ClockAnchor.from_dict({**_anchor().to_dict(), "pair_date": "yesterday"})

    assert loaded == _anchor(pair_date=None)
