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
    SEARCH_AHEAD_MAX_DAYS,
    ClockAnchor,
    ClockSearchResult,
    HeardEid,
    HeardEidBuffer,
    SearchKey,
    _nearest_first,
    anchor_epoch,
    build_search_keys,
    counter_zero_date,
    search_clock_counter,
)
from custom_components.googlefindmy.FMDNCrypto.eid_generator import (
    FHNA_COUNTER_MASK,
    LEGACY_EID_LENGTH,
    MEASURED_COMPONENT_ROWS,
    MODERN_EID_LENGTH,
    ROTATION_PERIOD,
    EidVariant,
    derive_component_key,
    generate_eid_variant,
)

EIK = bytes(range(32))
OTHER_EIK = bytes(range(1, 33))
LEGACY = EidVariant.LEGACY_SECP160R1_X20_BE
KEYS = build_search_keys([EIK])

# The expectation a search starts at, a clock 40 rotation periods behind it,
# one 25 periods ahead of it, and the reach ahead (30 periods).
CENTRE = 100 * ROTATION_PERIOD
BEHIND = 60 * ROTATION_PERIOD
AHEAD = 125 * ROTATION_PERIOD
UPPER = 130 * ROTATION_PERIOD


def _eid(counter: int, variant: EidVariant = LEGACY, eik: bytes = EIK) -> bytes:
    """Return the EID the reference generator derives."""
    return generate_eid_variant(eik, counter, variant)


def _search(targets: set[bytes], **overrides: object) -> ClockSearchResult:
    """Run a search around ``CENTRE`` without the pauses a real one takes."""
    options: dict[str, object] = {
        "centre": CENTRE,
        "upper": UPPER,
        "pause": None,
    }
    options.update(overrides)
    keys = options.pop("keys", KEYS)
    return search_clock_counter(keys, targets, **options)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# _nearest_first
# ---------------------------------------------------------------------------


def _windows(centre: int, lowest: int, highest: int) -> list[int]:
    """Return the search order in rotation windows instead of seconds."""
    return [
        counter // ROTATION_PERIOD
        for counter in _nearest_first(
            centre * ROTATION_PERIOD,
            lowest * ROTATION_PERIOD,
            highest * ROTATION_PERIOD,
        )
    ]


def test_order_alternates_outwards_from_the_centre() -> None:
    """The centre first, then one window ahead, one behind, two ahead, ..."""
    assert _windows(5, 2, 8) == [5, 6, 4, 7, 3, 8, 2]


def test_order_continues_on_the_longer_side() -> None:
    """When one side is used up, the other is walked to its end."""
    assert _windows(2, 0, 7) == [2, 3, 1, 4, 0, 5, 6, 7]
    assert _windows(6, 0, 7) == [6, 7, 5, 4, 3, 2, 1, 0]


def test_order_of_a_single_window() -> None:
    """A range of one window yields that window once."""
    assert _windows(3, 3, 3) == [3]


def test_order_visits_every_window_once() -> None:
    """No window is skipped and none repeated, wherever the centre lies."""
    for centre in (0, 1, 17, 39, 40):
        order = _windows(centre, 0, 40)
        assert sorted(order) == list(range(41))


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

    outcome = _search({target})

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == BEHIND
    assert outcome.variant is not None
    assert _eid(outcome.counter, outcome.variant) == target
    assert outcome.matched_eid == target
    assert outcome.is_reversed is False
    assert outcome.key_index == 0
    assert outcome.component is None
    assert outcome.search_centre == CENTRE
    assert outcome.searched_lowest == BEHIND
    # 30 windows ahead exist, so both sides were walked 30 deep, then the
    # search went on behind alone: centre + 30 + 30 + 10.
    assert outcome.searched_highest == UPPER
    assert outcome.counters_checked == 71


def test_search_finds_a_clock_that_runs_ahead() -> None:
    """A counter above the expectation is found on the way up."""
    outcome = _search({_eid(AHEAD)})

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == AHEAD
    assert outcome.searched_highest == AHEAD
    # Centre, then 24 pairs, then the 25th window ahead.
    assert outcome.searched_lowest == CENTRE - 24 * ROTATION_PERIOD
    assert outcome.counters_checked == 50


def test_search_tries_the_nearest_counter_first() -> None:
    """Two own EIDs among the targets: the one nearer to the centre wins."""
    near = _eid(CENTRE + 3 * ROTATION_PERIOD)
    far = _eid(CENTRE - 20 * ROTATION_PERIOD)

    outcome = _search({near, far})

    assert outcome.matched_eid == near
    assert outcome.counters_checked == 6


def test_search_at_the_expectation_needs_one_counter() -> None:
    """A clock that runs as expected is the first counter tried."""
    outcome = _search({_eid(CENTRE)}, centre=CENTRE + 700)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == CENTRE
    assert outcome.counters_checked == 1


def test_search_reaches_counter_zero() -> None:
    """A clock that restarted at zero is the last counter tried, and found."""
    outcome = _search({_eid(0)})

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == 0
    assert outcome.searched_lowest == 0
    assert outcome.counters_checked == 131


def test_search_reaches_the_aligned_upper_bound() -> None:
    """An unaligned ``upper`` is cut to its rotation boundary, which is tried."""
    outcome = _search({_eid(UPPER)}, upper=UPPER + 700)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == UPPER


def test_search_includes_the_window_of_the_lower_bound() -> None:
    """``lower`` names a counter; the window that contains it is searched."""
    target = _eid(BEHIND)

    inside = _search({target}, lower=BEHIND + 500)
    outside = _search({target}, lower=BEHIND + ROTATION_PERIOD)

    assert inside.result == RESULT_MATCH
    assert outside.result == RESULT_NO_MATCH
    assert outside.searched_lowest == BEHIND + ROTATION_PERIOD


def test_search_matches_a_reversed_advertisement() -> None:
    """A target heard with its bytes reversed matches and says so."""
    heard = _eid(BEHIND)[::-1]

    outcome = _search({heard})

    assert outcome.result == RESULT_MATCH
    assert outcome.is_reversed is True
    assert outcome.matched_eid == heard
    assert outcome.as_report()["reversed"] is True


def test_search_picks_the_own_eid_among_foreign_targets() -> None:
    """Targets of other keys cost nothing and never match."""
    own = _eid(BEHIND)
    foreign = {_eid(counter, eik=OTHER_EIK) for counter in range(0, UPPER, 4096)}

    outcome = _search(foreign | {own})

    assert outcome.result == RESULT_MATCH
    assert outcome.matched_eid == own


def test_search_reports_no_match_over_the_whole_range() -> None:
    """Only foreign targets: every counter from zero to ``upper`` is tried."""
    outcome = _search({_eid(BEHIND, eik=OTHER_EIK)})

    assert outcome.result == RESULT_NO_MATCH
    assert outcome.counters_checked == 131
    assert outcome.search_centre == CENTRE
    assert outcome.searched_lowest == 0
    assert outcome.searched_highest == UPPER
    assert outcome.counter is None
    assert outcome.variant is None
    assert outcome.key_index is None
    assert outcome.matched_eid is None


def test_search_ignores_a_counter_past_the_range() -> None:
    """An EID of a counter above ``upper`` is not found."""
    outcome = _search({_eid(UPPER + ROTATION_PERIOD)}, lower=BEHIND)

    assert outcome.result == RESULT_NO_MATCH


def test_search_clamps_the_centre_into_the_range() -> None:
    """A centre outside the range starts at the nearest bound."""
    above = _search({_eid(UPPER)}, centre=UPPER + 50 * ROTATION_PERIOD)
    below = _search({_eid(BEHIND)}, centre=0, lower=BEHIND)

    assert (above.counters_checked, above.search_centre) == (1, UPPER)
    assert (below.counters_checked, below.search_centre) == (1, BEHIND)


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
    outcome = _search(targets)

    assert outcome.result == RESULT_MATCH
    assert outcome.variants == expected_variants


@pytest.mark.parametrize("targets", [set(), {b"\x01" * 8}, {b"\x01" * 21}])
def test_search_without_usable_targets_does_no_work(targets: set[bytes]) -> None:
    """Nothing of an EID length to compare with: no counter is derived."""
    outcome = _search(targets)

    assert outcome.result == RESULT_NO_TARGETS
    assert outcome.counters_checked == 0
    assert outcome.search_centre is None
    assert outcome.searched_lowest is None
    assert outcome.searched_highest is None


def test_search_with_an_empty_range_does_no_work() -> None:
    """``upper`` below ``lower`` is an empty range, not an error."""
    outcome = _search({_eid(0)}, upper=0, lower=UPPER)

    assert outcome.result == RESULT_NO_MATCH
    assert outcome.counters_checked == 0


def test_search_clamps_the_upper_bound_to_the_counter_width() -> None:
    """The counter is 32 bits wide; a larger ``upper`` ends at its top."""
    top = FHNA_COUNTER_MASK - FHNA_COUNTER_MASK % ROTATION_PERIOD

    outcome = _search(
        {_eid(top)},
        centre=FHNA_COUNTER_MASK + 9_000_000,
        upper=FHNA_COUNTER_MASK + 5_000_000,
        lower=top,
    )

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == top


def test_the_largest_reach_covers_the_whole_counter() -> None:
    """``SEARCH_AHEAD_MAX_DAYS`` past any expectation is past the last counter."""
    assert SEARCH_AHEAD_MAX_DAYS * 86400 > FHNA_COUNTER_MASK
    assert (SEARCH_AHEAD_MAX_DAYS - 1) * 86400 <= FHNA_COUNTER_MASK


def test_search_stops_on_the_stop_flag() -> None:
    """A set flag ends the search before the first counter."""
    stop = threading.Event()
    stop.set()

    outcome = _search({_eid(0)}, stop=stop)

    assert outcome.result == RESULT_CANCELLED
    assert outcome.counters_checked == 0
    assert outcome.matched_eid is None


def test_search_stops_when_the_time_budget_is_spent() -> None:
    """The budget is checked between batches and reported as such.

    Cut short, the search has covered the counters nearest to the centre on
    both sides, which is the point of the search order.
    """
    ticks = iter(range(0, 10_000, 10))
    centre = 2_000 * ROTATION_PERIOD

    outcome = _search(
        {_eid(0)},
        centre=centre,
        upper=4_000 * ROTATION_PERIOD,
        time_budget=15.0,
        now=lambda: float(next(ticks)),
    )

    # Clock readings: start 0, first check 10 (within budget), second 20.
    assert outcome.result == RESULT_TIME_BUDGET_EXHAUSTED
    assert outcome.counters_checked == 256
    assert outcome.searched_highest == centre + 128 * ROTATION_PERIOD
    assert outcome.searched_lowest == centre - 127 * ROTATION_PERIOD
    assert outcome.counter is None


def test_search_pauses_while_it_works() -> None:
    """A long search hands the interpreter over; a caller may switch that off."""
    pauses: list[None] = []
    ticks = iter(range(10_000))

    outcome = _search(
        {_eid(BEHIND, eik=OTHER_EIK)},
        now=lambda: float(next(ticks)),
        time_budget=1e9,
        pause=lambda: pauses.append(None),
    )

    # The fake clock advances a second per reading, far past the interval.
    assert outcome.result == RESULT_NO_MATCH
    assert len(pauses) == outcome.counters_checked == 131


def test_search_without_keys_is_a_caller_error() -> None:
    """No key to derive from is a programming error, not a miss."""
    with pytest.raises(ValueError, match="at least one key"):
        search_clock_counter((), {_eid(0)}, centre=CENTRE, upper=UPPER)


def test_search_result_shows_no_eid() -> None:
    """Neither the report nor the repr of an outcome carries the matched EID."""
    target = _eid(BEHIND)

    outcome = _search({target})
    shown = f"{outcome.as_report()!r} {outcome!r}"

    assert outcome.matched_eid == target
    assert target.hex() not in shown
    assert repr(target) not in shown
    assert set(outcome.as_report()) == {
        "result",
        "counters_checked",
        "search_centre",
        "searched_lowest",
        "searched_highest",
        "variants",
        "duration_s",
        "variant",
        "reversed",
        "counter",
        "identity_key_index",
        "component",
    }


def test_report_of_a_miss_has_no_match_fields() -> None:
    """Without a match the report names no variant and no counter."""
    report = ClockSearchResult(
        result=RESULT_NO_MATCH,
        counters_checked=3,
        duration_s=0.1,
        search_centre=1024,
        searched_lowest=0,
        searched_highest=2048,
        variants=4,
    ).as_report()

    assert report == {
        "result": RESULT_NO_MATCH,
        "counters_checked": 3,
        "search_centre": 1024,
        "searched_lowest": 0,
        "searched_highest": 2048,
        "variants": 4,
        "duration_s": 0.1,
    }


# ---------------------------------------------------------------------------
# Several keys: candidate identity keys and component series
# ---------------------------------------------------------------------------


def test_search_keys_put_identity_keys_before_their_series() -> None:
    """Every identity key first, then the series of each, by component."""
    keys = build_search_keys([EIK, OTHER_EIK], components=(2, 0))

    assert [(key.index, key.component) for key in keys] == [
        (0, None),
        (1, None),
        (0, 0),
        (0, 2),
        (1, 0),
        (1, 2),
    ]
    assert keys[0].key == EIK
    assert keys[3].key == derive_component_key(EIK, 2)


@pytest.mark.parametrize("eik", [b"", b"\x00" * 16, b"\x00" * 33])
def test_search_keys_reject_a_key_of_the_wrong_length(eik: bytes) -> None:
    """A key that is no identity key is a caller error, not a miss."""
    with pytest.raises(ValueError, match="32 bytes"):
        build_search_keys([eik])


def test_search_key_repr_hides_the_key() -> None:
    """A search key in a traceback or a debug print shows no key bytes."""
    shown = repr(SearchKey(key=EIK, index=0))

    assert EIK.hex() not in shown
    assert repr(EIK) not in shown


def test_search_finds_the_eid_of_a_second_candidate_key() -> None:
    """A device can carry several identity keys; the report names the one."""
    target = _eid(BEHIND, eik=OTHER_EIK)

    outcome = _search({target}, keys=build_search_keys([EIK, OTHER_EIK]))

    assert outcome.result == RESULT_MATCH
    assert outcome.key_index == 1
    assert outcome.component is None
    assert outcome.variants == 8
    assert outcome.as_report()["identity_key_index"] == 1


@pytest.mark.parametrize("component", MEASURED_COMPONENT_ROWS)
def test_search_finds_the_eid_of_a_component_series(component: int) -> None:
    """A series EID is the legacy EID of the series key, as the resolver builds it."""
    target = _eid(BEHIND, eik=derive_component_key(EIK, component))
    keys = build_search_keys([EIK], components=MEASURED_COMPONENT_ROWS)

    outcome = _search({target}, keys=keys)

    assert outcome.result == RESULT_MATCH
    assert outcome.counter == BEHIND
    assert outcome.variant is LEGACY
    assert outcome.component == component
    assert outcome.key_index == 0
    assert outcome.variants == 4 + len(MEASURED_COMPONENT_ROWS)
    assert outcome.as_report()["component"] == component


def test_search_takes_a_series_eid_forward_only() -> None:
    """The resolver registers a series EID forward only, so does the search."""
    reversed_target = _eid(BEHIND, eik=derive_component_key(EIK, 1))[::-1]
    keys = build_search_keys([EIK], components=(1,))

    outcome = _search({reversed_target}, keys=keys)

    assert outcome.result == RESULT_NO_MATCH


def test_search_skips_series_keys_for_long_targets() -> None:
    """A series is only known as a 20-byte EID; 32-byte targets do not need it."""
    keys = build_search_keys([EIK], components=MEASURED_COMPONENT_ROWS)

    outcome = _search({_eid(BEHIND, EidVariant.SPEC_P256_X32_BE)}, keys=keys)

    assert outcome.result == RESULT_MATCH
    assert outcome.variants == 3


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


def test_anchor_epoch_of_a_counter_above_the_unix_time_is_negative() -> None:
    """A clock far ahead started, on paper, before 1970; that is a valid anchor."""
    observed_at = 1_800_000_000.0
    counter = 3_000_000 * ROTATION_PERIOD

    epoch = anchor_epoch(observed_at, counter)

    assert epoch < 0
    clock_then = int(observed_at) - epoch
    assert clock_then - clock_then % ROTATION_PERIOD == counter


@pytest.mark.parametrize(
    ("epoch", "date"),
    [
        (0, "1970-01-01"),
        (1_800_000_000, "2027-01-15"),
        # The last second of a day and the first of the next, in UTC.
        (1_747_353_599, "2025-05-15"),
        (1_747_353_600, "2025-05-16"),
        # A counter above the Unix time gives an epoch before 1970.
        (-1, "1969-12-31"),
        (-(0xFFFFFFFF - 1_800_000_000), "1890-12-09"),
    ],
)
def test_counter_zero_date_is_the_utc_day(epoch: int, date: str) -> None:
    """The date a report shows for the second a clock was zero."""
    assert counter_zero_date(epoch) == date


# ---------------------------------------------------------------------------
# HeardEidBuffer
# ---------------------------------------------------------------------------


def _legacy(index: int) -> bytes:
    return index.to_bytes(LEGACY_EID_LENGTH, "big")


def test_buffer_keeps_the_newest_sighting_of_each_eid() -> None:
    """Sightings arrive out of order; an older one never replaces a newer."""
    buffer = HeardEidBuffer()

    buffer.note(_legacy(1), 100.0)
    buffer.note(_legacy(1), 300.0)
    buffer.note(_legacy(1), 200.0)

    assert buffer.targets(300.0) == {_legacy(1): HeardEid(300.0)}


def test_buffer_keeps_only_eid_lengths() -> None:
    """Only the two lengths the protocol knows are remembered."""
    buffer = HeardEidBuffer()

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
    buffer = HeardEidBuffer(max_entries=3)

    buffer.note(_legacy(1), 1.0)
    buffer.note(_legacy(2), 2.0)
    buffer.note(_legacy(3), 3.0)
    buffer.note(_legacy(1), 4.0)  # heard again: now the newest
    buffer.note(_legacy(4), 5.0)

    assert len(buffer) == 3
    assert set(buffer.targets(5.0)) == {_legacy(1), _legacy(3), _legacy(4)}


def test_buffer_drops_entries_by_age_when_read() -> None:
    """An entry older than the limit is no target and is forgotten."""
    buffer = HeardEidBuffer(max_age=60.0)
    buffer.note(_legacy(1), 100.0)
    buffer.note(_legacy(2), 150.0)

    assert set(buffer.targets(160.0)) == {_legacy(1), _legacy(2)}
    assert set(buffer.targets(161.0)) == {_legacy(2)}
    assert len(buffer) == 1


def test_buffer_snapshot_is_independent() -> None:
    """A search works on a copy; later sightings do not reach it."""
    buffer = HeardEidBuffer()
    buffer.note(_legacy(1), 1.0)

    snapshot = buffer.targets(1.0)
    buffer.note(_legacy(2), 2.0)

    assert set(snapshot) == {_legacy(1)}


def test_buffer_discard_and_clear() -> None:
    """Single entries and the whole buffer can be forgotten."""
    buffer = HeardEidBuffer()
    buffer.note(_legacy(1), 1.0)
    buffer.note(_legacy(2), 1.0)

    buffer.discard(_legacy(1))
    buffer.discard(_legacy(9))  # unknown: no error
    assert set(buffer.targets(1.0)) == {_legacy(2)}

    buffer.clear()
    assert len(buffer) == 0


def test_buffer_keeps_the_strongest_signal_of_all_sightings() -> None:
    """The signal strength is the strongest heard, whatever the order."""
    buffer = HeardEidBuffer()

    buffer.note(_legacy(1), 100.0, rssi=-80)
    buffer.note(_legacy(1), 200.0, rssi=-40)
    buffer.note(_legacy(1), 300.0, rssi=-70)
    buffer.note(_legacy(1), 150.0, rssi=-30)  # older sighting, stronger signal
    buffer.note(_legacy(1), 400.0)  # a caller that reports no strength

    heard = buffer.targets(400.0)[_legacy(1)]
    assert heard.observed_at == 400.0
    assert heard.rssi == -30


def test_buffer_keeps_a_missing_signal_strength_missing() -> None:
    """Without a reported strength there is none, not a zero."""
    buffer = HeardEidBuffer()

    buffer.note(_legacy(1), 100.0)
    buffer.note(_legacy(1), 200.0)

    assert buffer.targets(200.0)[_legacy(1)].rssi is None


def test_buffer_keeps_frame_length_and_devices_of_the_newest_sighting() -> None:
    """Frame length and attribution describe the newest sighting."""
    buffer = HeardEidBuffer()

    buffer.note(_legacy(1), 100.0, frame_length=22, device_ids=("dev-a",))
    buffer.note(_legacy(1), 300.0, frame_length=23, device_ids=("dev-a", "dev-b"))
    buffer.note(_legacy(1), 200.0, frame_length=21, device_ids=("dev-c",))

    heard = buffer.targets(300.0)[_legacy(1)]
    assert heard.frame_length == 23
    assert heard.device_ids == ("dev-a", "dev-b")


def test_buffer_keeps_a_known_frame_length_over_an_unknown_one() -> None:
    """A newer sighting without a frame length does not erase the known one."""
    buffer = HeardEidBuffer()

    buffer.note(_legacy(1), 100.0, frame_length=22)
    buffer.note(_legacy(1), 200.0)

    assert buffer.targets(200.0)[_legacy(1)].frame_length == 22


def test_an_older_sighting_does_not_refresh_an_entry() -> None:
    """Raising the strongest signal does not make an old entry young."""
    buffer = HeardEidBuffer(max_entries=2)

    buffer.note(_legacy(1), 10.0, rssi=-80)
    buffer.note(_legacy(2), 20.0)
    buffer.note(_legacy(1), 5.0, rssi=-40)  # older: only the strength counts
    buffer.note(_legacy(3), 30.0)

    assert set(buffer.targets(30.0)) == {_legacy(2), _legacy(3)}


def test_heard_eid_carries_no_address() -> None:
    """What is remembered of an advertisement cannot identify its sender."""
    assert set(HeardEid.__slots__) == {
        "observed_at",
        "rssi",
        "frame_length",
        "device_ids",
    }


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
