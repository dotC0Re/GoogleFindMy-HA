# custom_components/googlefindmy/clock_auto_search.py
"""One beacon clock search per event, without a call.

The action ``googlefindmy.recover_beacon_clock`` finds the clock of a tracker
that is heard over Bluetooth but never matched (``eid_clock_recovery.py``).
Somebody has to notice the tracker and call it. This module calls the same
search on its own, once per event, for the events in which a shifted clock is
the likely cause:

* ``pair_date``: Google reports a pairing date for a device that this
  installation has not seen for it and that is recent. A tracker that was
  provisioned anew does not have to restart its clock (one was measured 78
  years ahead of its pairing date, ``docs/FMDN.md`` S3.3.1).
* ``silent``: silent although present. The device was matched over Bluetooth
  before, has not been for ``AUTO_SEARCH_SILENT_AFTER_S``, the cloud places
  it inside ``zone.home`` by an own report at most
  ``AUTO_SEARCH_PRESENCE_MAX_AGE_S`` old, and advertisements that matched no
  device are heard. All four at once: a tracker that is away is silent for
  the plain reason that it is away, and raises nothing. One event per
  silence: the next one needs a Bluetooth match in between. The time without
  a match counts from the start of this module at the earliest, because the
  resolver knows its matches in memory only.

An event is not a search yet. It waits, in this order:

1. for ``AUTO_SEARCH_GRACE_S`` after it was raised, so that the regular
   lookup can match the tracker first. A match at or after the pairing date
   settles the event without a search: the clock is where it is expected.
   A ``silent`` event skips this wait, the lookup had hours, and a match
   after it was raised settles it.
2. for the device to be present at home, by the check that raises
   ``silent``: a fresh own report inside ``zone.home``. A tracker that is
   away is not searched, whatever else is heard meanwhile; its event waits
   for the return.
3. for advertisements that matched no device. Without them a search has
   nothing to compare, and a tracker that is not in range is not searched.
4. for a running search to end. One search runs at a time.

No event waits for ever. A ``pair_date`` event waits for as long as its
pairing date would still raise it (``AUTO_SEARCH_PAIR_DATE_MAX_AGE_S`` after
that date), a ``silent`` event for ``AUTO_SEARCH_WAIT_LIMIT_S`` after it was
raised. An event that waited longer is dropped without a log record above
DEBUG and without a repair issue: a repair issue says that a search ran and
found nothing, never that none could run.

A search covers the whole counter, nearest to the stored clock anchors and to
the expectation first. Its start writes one INFO record with the device id,
the trigger and the number of targets, since its end may be hours away. It ends an event either way: a match stores the clock
anchor (the resolver does) and writes one WARNING record; a search that finds
nothing marks the event as not found and raises a repair issue for the device
(``beacon_clock_not_found_<device id>``), and nothing searches again for it on
its own. The fix flow of the issue requests exactly one more search
(``async_request_retry``); it skips the grace period, waits for targets like
any other and, if it cannot run in time, falls back to "not found" with the
issue still open. The issue closes when the clock is found, by a search or by
the regular lookup, and when the device leaves the registry. What is remembered per device, the pairing date last seen and the
open event, is kept in a store of its own so that a restart neither repeats
nor loses an event.

Limits, stated because they follow from what the module can know:

* Whether the advertisements that matched no device come from the tracker of
  the event is not known before the search. Presence says that the tracker
  is at home, not that it is the one heard: with the tracker at home but out
  of reach of every scanner, a neighbour's tracker in range is enough to
  start a search that cannot find it.
* Presence rests on the cloud position. With automatic location polling off
  for a device (the default) no fresh own report arrives unless something
  else locates the device, and neither event leads to a search for it:
  ``silent`` never fires, ``pair_date`` waits and expires.
* The config entry option ``automatic_clock_search`` (on by default) switches
  the events of that entry's devices off. The action is not affected.

Log records name a device by its Home Assistant device id only, never by its
name, an EID, an address or key material.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Protocol

from homeassistant.core import CALLBACK_TYPE, HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util.location import distance

from .const import (
    DEFAULT_AUTOMATIC_CLOCK_SEARCH,
    DOMAIN,
    ISSUE_BEACON_CLOCK_NOT_FOUND_KEY,
    OPT_AUTOMATIC_CLOCK_SEARCH,
)
from .eid_clock_recovery import (
    RESULT_MATCH,
    RESULT_NO_MATCH,
    RESULT_TIME_BUDGET_EXHAUSTED,
    SEARCH_AHEAD_MAX_DAYS,
)

if TYPE_CHECKING:
    from .coordinator.main import DeviceIdentity

_LOGGER = logging.getLogger(__name__)

AUTO_SEARCH_STORAGE_VERSION: Final = 1
AUTO_SEARCH_STORAGE_KEY: Final = f"{DOMAIN}_clock_auto_search"

# How often the open events are looked at. A look is a few dictionary reads.
AUTO_SEARCH_TICK_S: Final = 60

# A pairing date raises an event only while it is this recent. An older date
# that is new to this installation (a first start, a device whose key did not
# decrypt before) says nothing about a provisioning that just happened.
AUTO_SEARCH_PAIR_DATE_MAX_AGE_S: Final = 30 * 86400

# Time the regular lookup gets to match the tracker before a search starts.
AUTO_SEARCH_GRACE_S: Final = 30 * 60

# A ``silent`` event and a requested search that could not be searched for
# this long are over. A ``pair_date`` event waits for as long as its pairing
# date is recent instead (``AUTO_SEARCH_PAIR_DATE_MAX_AGE_S``).
AUTO_SEARCH_WAIT_LIMIT_S: Final = 48 * 3600

# The whole counter fits: 4 194 304 windows took 35 minutes per identity key
# at the rate measured on one installation (``docs/FMDN.md`` S3.3.1).
AUTO_SEARCH_TIME_BUDGET_S: Final = 2 * 3600.0
AUTO_SEARCH_AHEAD_DAYS: Final = SEARCH_AHEAD_MAX_DAYS

# A device that was matched over Bluetooth before counts as silent after this
# long without a match.
AUTO_SEARCH_SILENT_AFTER_S: Final = 3 * 3600

# The own report that places a silent device at home may be this old.
AUTO_SEARCH_PRESENCE_MAX_AGE_S: Final = 3600

# The last match is written to the store in steps of this size, not on every
# advertisement.
_LAST_MATCH_SAVE_STEP_S: Final = 3600

HOME_ZONE_ENTITY_ID: Final = "zone.home"

TRIGGER_PAIR_DATE: Final = "pair_date"
TRIGGER_SILENT: Final = "silent"

STATE_PENDING: Final = "pending"
STATE_NOT_FOUND: Final = "not_found"

_TRIGGERS: Final = frozenset({TRIGGER_PAIR_DATE, TRIGGER_SILENT})
_STATES: Final = frozenset({STATE_PENDING, STATE_NOT_FOUND})

# What ``async_tick`` did with an event, for the tests and the DEBUG record.
OUTCOME_FOUND: Final = "found"
OUTCOME_NOT_FOUND: Final = "not_found"
OUTCOME_DEFERRED: Final = "deferred"

# A requested search that could not run in time: back to "not found".
_REASON_RETRY_EXPIRED: Final = "requested search waited too long"


class _Sighting(Protocol):
    """The part of ``ConfirmedSighting`` this module reads."""

    @property
    def observed_at(self) -> int:
        """Return the wall-clock second of the sighting."""


class ClockSearchResolver(Protocol):
    """What the automatic search needs from ``GoogleFindMyEIDResolver``."""

    def clock_search_identities(self) -> dict[str, list[DeviceIdentity]]:
        """Return the identities of the last refresh, per registry id."""

    def clock_search_target_count(self) -> int:
        """Return how many heard EIDs matched no device."""

    @property
    def clock_search_running(self) -> bool:
        """Return whether a clock search runs right now."""

    def last_confirmed_sighting(self, registry_id: str) -> _Sighting | None:
        """Return the last sighting a lookup match confirmed."""

    async def async_recover_beacon_clock(
        self,
        identities: Sequence[DeviceIdentity],
        *,
        ahead_days: int = ...,
        time_budget_seconds: float = ...,
    ) -> dict[str, Any]:
        """Search the beacon clock of one tracker."""


@dataclass(slots=True)
class SearchEvent:
    """One reason to search a device's clock.

    Attributes:
        trigger: What raised the event (``TRIGGER_PAIR_DATE``).
        created: Wall-clock second the event was raised.
        state: ``STATE_PENDING`` until a search ended; ``STATE_NOT_FOUND``
            after one that found nothing. A found clock removes the event.
        pair_date: Pairing date the device reported when the event was raised.
        retry: The pending search was requested through the repair issue.
            ``created`` is then the second of the request.
    """

    trigger: str
    created: int
    state: str = STATE_PENDING
    pair_date: int | None = None
    retry: bool = False

    def as_dict(self) -> dict[str, Any]:
        """Return the stored form."""
        return {
            "trigger": self.trigger,
            "created": self.created,
            "state": self.state,
            "pair_date": self.pair_date,
            "retry": self.retry,
        }


@dataclass(slots=True)
class DeviceRecord:
    """What is remembered about one device.

    Attributes:
        pair_date: Pairing date last seen for the device, ``None`` if it never
            reported one.
        event: The open or failed event, ``None`` if there is none.
        last_match: Wall-clock second of a Bluetooth match of the device, kept
            so that "was matched before" outlives a restart. Written in
            steps, so it may lag the last match by up to an hour.
        silent_for: The last match the device's ``silent`` event was raised
            after; the next one needs a later match.
    """

    pair_date: int | None = None
    event: SearchEvent | None = None
    last_match: int | None = None
    silent_for: int | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return the stored form."""
        return {
            "pair_date": self.pair_date,
            "event": self.event.as_dict() if self.event is not None else None,
            "last_match": self.last_match,
            "silent_for": self.silent_for,
        }


def _positive_int(value: object) -> int | None:
    """Return ``value`` as a positive ``int``; ``None`` for anything else."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _event_from_stored(raw: object) -> SearchEvent | None:
    """Rebuild an event from its stored form; ``None`` if it is not one."""
    if not isinstance(raw, Mapping):
        return None
    trigger = raw.get("trigger")
    state = raw.get("state")
    created = _positive_int(raw.get("created"))
    if trigger not in _TRIGGERS or state not in _STATES or created is None:
        return None
    return SearchEvent(
        trigger=str(trigger),
        created=created,
        state=str(state),
        pair_date=_positive_int(raw.get("pair_date")),
        retry=raw.get("retry") is True,
    )


def _wait_over(event: SearchEvent, now_s: int) -> str | None:
    """Return why a pending event waited too long, ``None`` while it may wait.

    How long is too long depends on what waits. A ``pair_date`` event waits
    for its tracker to come home, which may take weeks, so it stands for as
    long as its pairing date would still raise it. A ``silent`` event was
    raised at home, and a requested search was asked for by somebody who is
    waiting; both get ``AUTO_SEARCH_WAIT_LIMIT_S``.
    """
    if event.retry:
        if now_s - event.created > AUTO_SEARCH_WAIT_LIMIT_S:
            return _REASON_RETRY_EXPIRED
        return None
    if event.trigger == TRIGGER_PAIR_DATE and event.pair_date is not None:
        if now_s - event.pair_date > AUTO_SEARCH_PAIR_DATE_MAX_AGE_S:
            return "pairing date no longer recent"
        return None
    if now_s - event.created > AUTO_SEARCH_WAIT_LIMIT_S:
        return "waited too long"
    return None


def beacon_clock_not_found_issue_id(registry_id: str) -> str:
    """Return the id of the repair issue for a device whose clock was not found."""
    return f"{ISSUE_BEACON_CLOCK_NOT_FOUND_KEY}_{registry_id}"


def device_label(hass: HomeAssistant, registry_id: str) -> str:
    """Return the name the user knows a device by, for the repair issue.

    For the Repairs UI only: a log record names the device by its id.
    """
    try:
        device = dr.async_get(hass).async_get(registry_id)
    except (AttributeError, KeyError, TypeError):
        device = None
    name = getattr(device, "name_by_user", None) or getattr(device, "name", None)
    return name if isinstance(name, str) and name else registry_id


def records_from_stored(raw: object) -> dict[str, DeviceRecord]:
    """Rebuild the device records from the store; malformed parts are left out."""
    devices = raw.get("devices") if isinstance(raw, Mapping) else None
    if not isinstance(devices, Mapping):
        return {}
    records: dict[str, DeviceRecord] = {}
    for registry_id, stored in devices.items():
        if not isinstance(registry_id, str) or not isinstance(stored, Mapping):
            continue
        records[registry_id] = DeviceRecord(
            pair_date=_positive_int(stored.get("pair_date")),
            event=_event_from_stored(stored.get("event")),
            last_match=_positive_int(stored.get("last_match")),
            silent_for=_positive_int(stored.get("silent_for")),
        )
    return records


def pair_date_raises_event(
    known: DeviceRecord | None, pair_date: int | None, *, now: int
) -> bool:
    """Return whether a reported pairing date is a new provisioning to search for.

    True when the date is later than the one remembered for the device (a
    device that is not remembered counts as "none") and at most
    ``AUTO_SEARCH_PAIR_DATE_MAX_AGE_S`` old. A date that went back, stayed or
    lies in the future raises nothing: the sources of a pairing date are read
    cache first and may disagree for a moment, and only a later provisioning
    is one.
    """
    if pair_date is None or pair_date > now:
        return False
    previous = known.pair_date if known is not None else None
    if previous is not None and pair_date <= previous:
        return False
    return now - pair_date <= AUTO_SEARCH_PAIR_DATE_MAX_AGE_S


class BeaconClockAutoSearch:
    """Raises, waits for and runs the automatic beacon clock searches.

    One instance serves the domain, beside the resolver it reads from. All
    methods run on the event loop; the search itself runs in the resolver's
    worker thread.
    """

    def __init__(self, hass: HomeAssistant, resolver: ClockSearchResolver) -> None:
        """Bind the search to Home Assistant and to the resolver it calls."""
        self.hass = hass
        self._resolver = resolver
        self._store: Store[dict[str, Any]] = Store(
            hass, AUTO_SEARCH_STORAGE_VERSION, AUTO_SEARCH_STORAGE_KEY
        )
        self._records: dict[str, DeviceRecord] = {}
        self._loaded = False
        self._unsub: CALLBACK_TYPE | None = None
        self._search_task: asyncio.Task[str] | None = None
        # Two config entries that set up at once start the same instance.
        self._start_lock = asyncio.Lock()
        # Second of the first look after a start: silence counts from here.
        self._watching_since: int | None = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def async_start(self) -> None:
        """Load what was remembered and start looking at the events."""
        async with self._start_lock:
            if not self._loaded:
                try:
                    stored = await self._store.async_load()
                except Exception as err:  # noqa: BLE001 - a broken store starts empty
                    _LOGGER.warning(
                        "Automatic clock search state could not be loaded (%s); "
                        "starting without it",
                        type(err).__name__,
                    )
                    stored = None
                self._records = records_from_stored(stored)
                self._loaded = True
        if self._unsub is None:
            self._unsub = async_track_time_interval(
                self.hass, self._handle_tick, timedelta(seconds=AUTO_SEARCH_TICK_S)
            )

    def stop(self) -> None:
        """Stop looking at the events and cancel a running search."""
        if self._unsub is not None:
            self._unsub()
            self._unsub = None
        task = self._search_task
        if task is not None and not task.done():
            task.cancel()
        self._search_task = None

    async def _handle_tick(self, _now: datetime) -> None:
        """Timer callback."""
        await self.async_tick()

    # ------------------------------------------------------------------
    # Reading
    # ------------------------------------------------------------------

    def event_for(self, registry_id: str) -> SearchEvent | None:
        """Return the open or failed event of a device, if any."""
        record = self._records.get(registry_id)
        return record.event if record is not None else None

    @property
    def search_task(self) -> asyncio.Task[str] | None:
        """Return the task of the running search, ``None`` if none runs."""
        task = self._search_task
        return task if task is not None and not task.done() else None

    # ------------------------------------------------------------------
    # One look at the events
    # ------------------------------------------------------------------

    async def async_tick(self, *, now: float | None = None) -> None:
        """Note what the devices report, settle events and start one search.

        Args:
            now: Wall-clock time, for tests; the current time otherwise.
        """
        if not self._loaded:
            return
        now_s = int(time.time() if now is None else now)
        identities = self._resolver.clock_search_identities()
        changed = self._prune_records(identities)
        if self._watching_since is None:
            self._watching_since = now_s
        changed |= self._note_identities(identities, now_s)
        changed |= self._note_silence(identities, now_s)
        changed |= self._settle_events(identities, now_s)
        if changed:
            await self._async_save()
        self._start_next_search(identities, now_s)

    def _entry_enabled(self, entry_id: str | None) -> bool:
        """Return whether the device's config entry allows automatic searches."""
        if not entry_id:
            return False
        entry = self.hass.config_entries.async_get_entry(entry_id)
        if entry is None:
            return False
        for source in (entry.options, entry.data):
            if OPT_AUTOMATIC_CLOCK_SEARCH in source:
                return bool(source[OPT_AUTOMATIC_CLOCK_SEARCH])
        return DEFAULT_AUTOMATIC_CLOCK_SEARCH

    def _note_identities(
        self, identities: Mapping[str, Sequence[DeviceIdentity]], now_s: int
    ) -> bool:
        """Remember each device's pairing date and raise the events it calls for."""
        changed = False
        for registry_id, device_identities in identities.items():
            identity = device_identities[0]
            pair_date = _positive_int(getattr(identity, "pair_date", None))
            if pair_date is None:
                # Missing for a moment is not a change (as for the anchor).
                continue
            record = self._records.get(registry_id)
            if record is not None and record.pair_date == pair_date:
                continue
            raises = pair_date_raises_event(record, pair_date, now=now_s)
            if record is None:
                record = self._records[registry_id] = DeviceRecord()
            record.pair_date = pair_date
            changed = True
            if not raises or not self._entry_enabled(
                getattr(identity, "config_entry_id", None)
            ):
                continue
            # A new provisioning replaces whatever was open for the old one.
            if record.event is not None:
                self._clear_issue(registry_id)
            record.event = SearchEvent(
                trigger=TRIGGER_PAIR_DATE, created=now_s, pair_date=pair_date
            )
            _LOGGER.debug(
                "Automatic clock search: event %s raised for device %s",
                TRIGGER_PAIR_DATE,
                registry_id,
            )
        return changed

    def _settle_events(
        self, identities: Mapping[str, Sequence[DeviceIdentity]], now_s: int
    ) -> bool:
        """Drop the pending events that need no search any more."""
        changed = False
        for registry_id, record in self._records.items():
            event = record.event
            if event is None:
                continue
            reason = self._settle_reason(registry_id, event, identities, now_s)
            if reason is None:
                continue
            changed = True
            if reason == _REASON_RETRY_EXPIRED:
                # The requested search could not run: as before the request.
                event.state = STATE_NOT_FOUND
                event.retry = False
            else:
                record.event = None
                self._clear_issue(registry_id)
            _LOGGER.debug(
                "Automatic clock search: event of device %s dropped (%s)",
                registry_id,
                reason,
            )
        return changed

    def _settle_reason(
        self,
        registry_id: str,
        event: SearchEvent,
        identities: Mapping[str, Sequence[DeviceIdentity]],
        now_s: int,
    ) -> str | None:
        """Return why an event is over, ``None`` if it stands as it is.

        A failed event stands until the device is matched; a pending one
        also ends when it waited too long (``_wait_over``) or was switched
        off.
        """
        sighting = self._resolver.last_confirmed_sighting(registry_id)
        since = event.pair_date if event.pair_date is not None else event.created
        if sighting is not None and sighting.observed_at >= since:
            return "matched by the regular lookup"
        if event.state != STATE_PENDING:
            return None
        waited = _wait_over(event, now_s)
        if waited is not None:
            return waited
        device_identities = identities.get(registry_id)
        if device_identities and not self._entry_enabled(
            getattr(device_identities[0], "config_entry_id", None)
        ):
            return "switched off for the config entry"
        return None

    def _start_next_search(
        self, identities: Mapping[str, Sequence[DeviceIdentity]], now_s: int
    ) -> None:
        """Start the search of the oldest event that is ready, if none runs."""
        if self.search_task is not None or self._resolver.clock_search_running:
            return
        ready = [
            (record.event.created, registry_id)
            for registry_id, record in self._records.items()
            if record.event is not None
            and record.event.state == STATE_PENDING
            and identities.get(registry_id)
            and self._event_ready(record.event, identities[registry_id][0], now_s)
        ]
        if not ready:
            return
        targets = self._resolver.clock_search_target_count()
        if targets <= 0:
            # Nothing was heard that matched no device: nothing to compare.
            return
        _created, registry_id = min(ready)
        event = self._records[registry_id].event
        # INFO, like the end without a match: a search runs for up to
        # AUTO_SEARCH_TIME_BUDGET_S and keeps a CPU core busy, and the
        # record of its end may be hours away.
        _LOGGER.info(
            "Automatic beacon clock search started for device %s "
            "(trigger=%s%s, targets=%s, budget=%ss)",
            registry_id,
            event.trigger if event is not None else None,
            ", requested again" if event is not None and event.retry else "",
            targets,
            int(AUTO_SEARCH_TIME_BUDGET_S),
        )
        self._search_task = self.hass.async_create_background_task(
            self._async_search(registry_id, list(identities[registry_id])),
            name="googlefindmy_clock_auto_search",
        )

    def _event_ready(
        self, event: SearchEvent, identity: DeviceIdentity, now_s: int
    ) -> bool:
        """Return whether a pending event may be searched now.

        A requested search is: the user asked for it, and says where the
        tracker is by asking. Any other is only while its device is present
        at home, so that a tracker that is away is never searched; a
        ``pair_date`` event waits for the grace period first.
        """
        if event.retry:
            return True
        if (
            event.trigger != TRIGGER_SILENT
            and now_s - event.created < AUTO_SEARCH_GRACE_S
        ):
            return False
        return self._present_at_home(identity, now_s)

    # ------------------------------------------------------------------
    # Silent although present
    # ------------------------------------------------------------------

    def _note_silence(
        self, identities: Mapping[str, Sequence[DeviceIdentity]], now_s: int
    ) -> bool:
        """Remember Bluetooth matches and raise the ``silent`` events."""
        changed = False
        watching_since = self._watching_since or now_s
        targets: int | None = None
        for registry_id, device_identities in identities.items():
            record = self._records.get(registry_id)
            sighting = self._resolver.last_confirmed_sighting(registry_id)
            seen = _positive_int(getattr(sighting, "observed_at", None))
            stored = record.last_match if record is not None else None
            last_match = max(seen or 0, stored or 0) or None
            if last_match is None:
                # Never matched over Bluetooth: nothing fell silent.
                continue
            if record is None:
                record = self._records[registry_id] = DeviceRecord()
            if stored is None or last_match - stored >= _LAST_MATCH_SAVE_STEP_S:
                record.last_match = last_match
                changed = True
            if record.event is not None:
                continue
            if record.silent_for is not None and last_match <= record.silent_for:
                # This silence had its event.
                continue
            if now_s - max(last_match, watching_since) < AUTO_SEARCH_SILENT_AFTER_S:
                continue
            identity = device_identities[0]
            if not self._entry_enabled(getattr(identity, "config_entry_id", None)):
                continue
            if targets is None:
                targets = self._resolver.clock_search_target_count()
            if targets <= 0 or not self._present_at_home(identity, now_s):
                continue
            record.last_match = last_match
            record.silent_for = last_match
            record.event = SearchEvent(trigger=TRIGGER_SILENT, created=now_s)
            changed = True
            _LOGGER.debug(
                "Automatic clock search: event %s raised for device %s",
                TRIGGER_SILENT,
                registry_id,
            )
        return changed

    def _cloud_row(self, identity: DeviceIdentity) -> Mapping[str, Any] | None:
        """Return the cached cloud location row of a device, if there is one."""
        bucket = self.hass.data.get(DOMAIN)
        entries = bucket.get("entries") if isinstance(bucket, Mapping) else None
        if not isinstance(entries, Mapping):
            return None
        runtime = entries.get(getattr(identity, "config_entry_id", None))
        for holder in (runtime, getattr(runtime, "coordinator", None)):
            reader = getattr(holder, "get_device_location_data", None)
            if callable(reader):
                # The coordinator keys its rows by the Google id without the
                # account prefix a canonical id may carry.
                row = reader(str(identity.canonical_id).rsplit(":", 1)[-1])
                return row if isinstance(row, Mapping) else None
        return None

    def _present_at_home(  # noqa: PLR0911 - fails closed, one reason per exit
        self, identity: DeviceIdentity, now_s: int
    ) -> bool:
        """Return whether a fresh own report places the device inside ``zone.home``.

        Fails closed: no row, a report of the network, an old report, no
        coordinates or no home zone all mean "not known to be at home". The
        position is compared, never logged.
        """
        row = self._cloud_row(identity)
        if row is None:
            return False
        if not row.get("is_own_report") or row.get("is_network_report"):
            return False
        seen = row.get("last_seen")
        if isinstance(seen, bool) or not isinstance(seen, (int, float)):
            return False
        if not 0 <= now_s - seen <= AUTO_SEARCH_PRESENCE_MAX_AGE_S:
            return False
        home = self.hass.states.get(HOME_ZONE_ENTITY_ID)
        attributes = getattr(home, "attributes", None)
        if not isinstance(attributes, Mapping):
            return False
        values = (
            row.get("latitude"),
            row.get("longitude"),
            attributes.get("latitude"),
            attributes.get("longitude"),
            attributes.get("radius"),
        )
        if any(
            isinstance(value, bool) or not isinstance(value, (int, float))
            for value in values
        ):
            return False
        latitude, longitude, home_latitude, home_longitude, radius = values
        away = distance(latitude, longitude, home_latitude, home_longitude)
        return away is not None and away <= radius

    # ------------------------------------------------------------------
    # The search
    # ------------------------------------------------------------------

    async def _async_search(
        self, registry_id: str, identities: Sequence[DeviceIdentity]
    ) -> str:
        """Run one search for a device's event and record how it ended."""
        try:
            report = await self._resolver.async_recover_beacon_clock(
                identities,
                ahead_days=AUTO_SEARCH_AHEAD_DAYS,
                time_budget_seconds=AUTO_SEARCH_TIME_BUDGET_S,
            )
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001 - the event stays open
            _LOGGER.debug(
                "Automatic clock search for device %s failed: %s",
                registry_id,
                type(err).__name__,
            )
            return OUTCOME_DEFERRED
        return await self._async_record_result(registry_id, report)

    async def _async_record_result(
        self, registry_id: str, report: Mapping[str, Any]
    ) -> str:
        """Close or keep the event according to the search report."""
        record = self._records.get(registry_id)
        event = record.event if record is not None else None
        if record is None or event is None:
            return OUTCOME_DEFERRED
        result = report.get("result")
        if result == RESULT_MATCH:
            record.event = None
            self._clear_issue(registry_id)
            await self._async_save()
            # WARNING on purpose: the tracker was not attributed until now,
            # and this record is the only notice that it is again.
            _LOGGER.warning(
                "Automatic beacon clock search found the clock of device %s: "
                "offset=%ss (%s), counters_checked=%s, duration=%ss",
                registry_id,
                report.get("offset_seconds"),
                report.get("direction"),
                report.get("counters_checked"),
                report.get("duration_s"),
            )
            return OUTCOME_FOUND
        if result in (RESULT_NO_MATCH, RESULT_TIME_BUDGET_EXHAUSTED):
            event.state = STATE_NOT_FOUND
            event.retry = False
            self._raise_issue(registry_id)
            await self._async_save()
            _LOGGER.info(
                "Automatic beacon clock search found no clock for device %s "
                "(%s, counters_checked=%s, duration=%ss)",
                registry_id,
                result,
                report.get("counters_checked"),
                report.get("duration_s"),
            )
            return OUTCOME_NOT_FOUND
        # Nothing to search for, another search running, cancelled, or no
        # key or pairing date at the moment: the event waits on.
        _LOGGER.debug(
            "Automatic clock search for device %s deferred: %s", registry_id, result
        )
        return OUTCOME_DEFERRED

    # ------------------------------------------------------------------
    # The repair issue and the search it requests
    # ------------------------------------------------------------------

    async def async_request_retry(
        self, registry_id: str, *, now: float | None = None
    ) -> bool:
        """Request one more search for a device whose clock was not found.

        Called by the fix flow of the repair issue. The event becomes
        pending again without a grace period and is searched like any
        other: when targets were heard and no search runs.

        Args:
            registry_id: Home Assistant device registry id of the device.
            now: Wall-clock time, for tests; the current time otherwise.

        Returns:
            ``True`` if a search is requested now or was already; ``False``
            if the device has no failed event, so that nothing is left to
            repair.
        """
        event = self.event_for(registry_id)
        if event is None:
            return False
        if event.state == STATE_NOT_FOUND:
            event.state = STATE_PENDING
            event.retry = True
            event.created = int(time.time() if now is None else now)
            await self._async_save()
            _LOGGER.debug(
                "Automatic clock search: one more search requested for device %s",
                registry_id,
            )
        await self.async_tick(now=now)
        return True

    def _raise_issue(self, registry_id: str) -> None:
        """Create the repair issue of a device whose clock was not found."""
        try:
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                beacon_clock_not_found_issue_id(registry_id),
                is_fixable=True,
                # The failed event outlives a restart, so its issue does too.
                is_persistent=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=ISSUE_BEACON_CLOCK_NOT_FOUND_KEY,
                translation_placeholders={
                    "device": device_label(self.hass, registry_id)
                },
                data={"device_id": registry_id},
            )
        except Exception as err:  # noqa: BLE001 - the event state stands without it
            _LOGGER.debug(
                "Repair issue for device %s could not be created: %s",
                registry_id,
                type(err).__name__,
            )

    def _clear_issue(self, registry_id: str) -> None:
        """Delete the repair issue of a device, if there is one."""
        try:
            ir.async_delete_issue(
                self.hass, DOMAIN, beacon_clock_not_found_issue_id(registry_id)
            )
        except Exception as err:  # noqa: BLE001 - nothing depends on the delete
            _LOGGER.debug(
                "Repair issue for device %s could not be deleted: %s",
                registry_id,
                type(err).__name__,
            )

    def _prune_records(
        self, identities: Mapping[str, Sequence[DeviceIdentity]]
    ) -> bool:
        """Forget the devices that left the device registry, with their issue.

        A device that is merely absent from this refresh is kept: its config
        entry may be unloaded or its key may not decrypt for a moment.
        """
        absent = [
            registry_id
            for registry_id in self._records
            if registry_id not in identities
        ]
        if not absent:
            return False
        try:
            registry = dr.async_get(self.hass)
        except (AttributeError, KeyError, TypeError):
            # No device registry (shutdown, a test double): nothing is judged.
            return False
        changed = False
        for registry_id in absent:
            if registry.async_get(registry_id) is None:
                if self._records.pop(registry_id).event is not None:
                    self._clear_issue(registry_id)
                changed = True
        return changed

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    async def _async_save(self) -> None:
        """Write the device records to the store."""
        payload = {
            "devices": {
                registry_id: record.as_dict()
                for registry_id, record in self._records.items()
            }
        }
        try:
            await self._store.async_save(payload)
        except Exception as err:  # noqa: BLE001 - losing the write loses no search
            _LOGGER.debug(
                "Automatic clock search state could not be saved: %s",
                type(err).__name__,
            )
