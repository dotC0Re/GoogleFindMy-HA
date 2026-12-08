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

An event is not a search yet. It waits, in this order:

1. for ``AUTO_SEARCH_GRACE_S`` after it was raised, so that the regular
   lookup can match the tracker first. A match at or after the pairing date
   settles the event without a search: the clock is where it is expected.
2. for advertisements that matched no device. Without them a search has
   nothing to compare, and a tracker that is not in range is not searched.
3. for a running search to end. One search runs at a time.

An event that waits longer than ``AUTO_SEARCH_WAIT_LIMIT_S`` is dropped
without a log record above DEBUG and without a repair issue.

A search covers the whole counter, nearest to the stored clock anchors and to
the expectation first. It ends an event either way: a match stores the clock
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
  the event is not known before the search; a neighbour's tracker in range
  is enough to start it. The grace period and the recency of the pairing
  date keep such searches rare, they do not rule them out.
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

# An event that could not be searched for this long is dropped.
AUTO_SEARCH_WAIT_LIMIT_S: Final = 48 * 3600

# The whole counter fits: 4 194 304 windows took 35 minutes per identity key
# at the rate measured on one installation (``docs/FMDN.md`` S3.3.1).
AUTO_SEARCH_TIME_BUDGET_S: Final = 2 * 3600.0
AUTO_SEARCH_AHEAD_DAYS: Final = SEARCH_AHEAD_MAX_DAYS

TRIGGER_PAIR_DATE: Final = "pair_date"

STATE_PENDING: Final = "pending"
STATE_NOT_FOUND: Final = "not_found"

_TRIGGERS: Final = frozenset({TRIGGER_PAIR_DATE})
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
    """

    pair_date: int | None = None
    event: SearchEvent | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return the stored form."""
        return {
            "pair_date": self.pair_date,
            "event": self.event.as_dict() if self.event is not None else None,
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
        changed |= self._note_identities(identities, now_s)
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
        also ends when it waited too long or was switched off.
        """
        sighting = self._resolver.last_confirmed_sighting(registry_id)
        since = event.pair_date if event.pair_date is not None else event.created
        if sighting is not None and sighting.observed_at >= since:
            return "matched by the regular lookup"
        if event.state != STATE_PENDING:
            return None
        if now_s - event.created > AUTO_SEARCH_WAIT_LIMIT_S:
            return _REASON_RETRY_EXPIRED if event.retry else "waited too long"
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
            and (
                record.event.retry
                or now_s - record.event.created >= AUTO_SEARCH_GRACE_S
            )
            and identities.get(registry_id)
        ]
        if not ready:
            return
        if self._resolver.clock_search_target_count() <= 0:
            # Nothing was heard that matched no device: nothing to compare.
            return
        _created, registry_id = min(ready)
        self._search_task = self.hass.async_create_background_task(
            self._async_search(registry_id, list(identities[registry_id])),
            name="googlefindmy_clock_auto_search",
        )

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
