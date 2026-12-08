# Fork status (dotC0Re/GoogleFindMy-HA)

This file lives on the branch `fork/status` only. It records the state of
work in this fork and the decisions behind it. It is not part of any pull
request; keep it off feature branches.

Last update: 2026-12-08.

## Remotes

| Remote | Repository | Use |
|:--|:--|:--|
| `origin` | `dotC0Re/GoogleFindMy-HA` | The only remote that is pushed to. |
| `upstream` | `jleinenbach/GoogleFindMy-HA` | Target of a later pull request. |
| `bskando` | `BSkando/GoogleFindMy-HA` | Source of the released version that runs live (tag `1.9.0`). |

`main` of this fork follows `upstream/main` (`a1d8797f` on 2026-12-07,
integration version 1.15.43). Tag `1.9.0` is a direct ancestor of it.

## Work in progress

### Beacon clock recovery — branch `feat/beacon-clock-recovery`

Problem: trackers that are heard over Bluetooth but never attributed
locally, while their cloud reports still decrypt as own reports. Working
assumption: the tracker's clock does not run where the pairing date says, so
its EIDs lie outside the resolver's windows around that date.

First live test (2026-12-08, first commit): `no_match` from one day ahead
down to 0. What was observed since: the trackers that are not attributed are
exactly those that were paired anew recently, the ones with their original
pairing date resolve. Current hypothesis, not measured: such a tracker keeps
counting across a new provisioning, so its clock runs ahead of the pairing
date by its age. The second commit searches there.

Third live test (2026-12-08, second commit, search of the whole counter):
`match` for one tracker that was provisioned anew shortly before. Its
counter stands about 28 400 days (78 years) ahead of `now - pair_date`,
far more than its age, so the hypothesis above does not hold for it; why
the counter stands there is not known. The identity key is the right one.
The search needed 2 397 058 windows and 35 minutes. With the stored anchor
the tracker is attributed over Bluetooth again (confirmed the same day).
The fourth commit lets the next search start at the stored anchors and at
a counter given with the call.

What the branch adds (nine commits on top of `main`, see `COMMITS` below):

* Action `googlefindmy.recover_beacon_clock` (administrators only, returns a
  response, sends nothing). It compares the advertisements that matched no
  device with one tracker's keys, rotation window by rotation window,
  nearest to `now - pair_date` first: down to 0 and up to `ahead_days` past
  it (default three years, at most the whole 32-bit counter).
* Options: `listen_seconds`, `ahead_days`, `time_budget_seconds`, `min_rssi`,
  `include_matched` (cross-check on a tracker that resolves normally; stores
  nothing).
* The response lists what was heard by signal strength, age and payload
  length, never by EID or address, and gives two UTC dates to compare: the
  provisioning the expectation rests on and, on a match, the day the found
  clock showed 0.
* Every candidate identity key of the device is searched, and for a device
  with several FMDN components the component series.
* A match is stored as a clock anchor (`googlefindmy_eid_clock_anchors`) and
  becomes a time basis `clock_anchor` beside `pair_date`; the regular
  lookup and lock take over from there.
* Documentation: `docs/FMDN.md` section S3.3.1.
* Action `googlefindmy.check_device_keys` (administrators only, returns a
  response, reads only; third commit). Second live test: `no_match` over
  the default reach, so the next question is whether the resolver uses the
  identity key Google stores. The action reads the three places the
  coordinator takes a device's keys from (`cache`, `live`, `last`), decrypts
  the encrypted identity key each carries and reports whether they agree
  with each other and with the resolver. With `refresh: true` it also reads
  a device list fetched for that call, compares the stored ring, recovery
  and unwanted tracking protection keys with those the decrypted identity
  key yields, and describes `keyRotationInformation` by counts, lengths and
  dates. The response holds truth values, counts, dates and four-character
  fingerprints, never a key. Documentation: `docs/FMDN.md` section S14.
* Further places to start a search (fourth commit): `counter_hint`, a
  counter given with the call, and the counter each of the 8 clock anchors
  learned last yields for now. Each is searched `ahead_days` to either
  side; stretches that touch are joined and divided, no counter is tried
  twice, and the walks take turns, so a search that runs out of time has
  covered the same width around every centre. The response lists the
  centres (`centres`) and names the one a match was found from
  (`centre_source`).
* Automatic search (`clock_auto_search.py`, commits five to seven and nine, documented in the eighth), behind
  the config entry option `automatic_clock_search`, on by default. One
  search per event: after a pairing date that is new to the installation
  and at most 30 days old, and for a device that was matched before, is
  silent for 3 hours, is placed inside `zone.home` by an own report at most
  1 hour old and is heard unmatched. A tracker that is away does not raise
  the second event, and since the ninth commit no event of either kind is
  searched while its tracker is away: a `pair_date` event waits for the
  same fresh own report inside `zone.home` until its pairing date is more
  than 30 days old and then expires without a repair issue. A search covers the whole counter with a budget of two
  hours; a match writes one WARNING record, a search that finds nothing
  raises a fixable repair issue per device whose fix flow requests exactly
  one more search. Documentation: `docs/FMDN.md` S3.3.1, "Automatic
  search".

State:

| Step | State |
|:--|:--|
| Design reviewed | Done 2026-12-07 |
| First live test | Done 2026-12-08: `no_match`, search did not reach ahead |
| Search ahead, target check, cross-check | Done 2026-12-08 (second commit) |
| Implementation, tests, local checks | Done 2026-12-07 and 2026-12-08 (results below) |
| Pushed to `origin` | Done |
| Second live test | Done 2026-12-08: `no_match` over the default reach |
| Key material check | Done 2026-12-08 (third commit); live call open |
| Third live test | Done 2026-12-08: `match` by a search of the whole counter; attribution over Bluetooth confirmed |
| Search at a hint and at stored anchors | Done 2026-12-08 (fourth commit); live call open |
| Automatic search, repair issue, option | Done 2026-12-08 (commits five to eight); live test open |
| Pull request to `upstream` | Open; only after a successful live test and explicit approval |

COMMITS:

* `210205c791ca9f2c48db3ff93844cf11106e385c` (`feat(eid_resolver): recover a tracker's shifted beacon clock`)
* `0021f737691233e508fe13b737ab2411aec14aae` (`feat(eid_resolver): search a beacon clock ahead and verify the search`)
* `b8d25585ec4d7147fc8d01c5a1e56386ffeb1d3d` (`feat(services): add a read-only check of a tracker's key material`)
* `8f9731688210a88618461994e89ff6ad1e3e39f4` (`feat(eid_resolver): start a beacon clock search at a hint and at stored anchors`)
* `2cb7e04227962fd930394d28c9f02a88d23db8c0` (`feat(eid_resolver): search a beacon clock once after a new pairing date`)
* `d5e0b2bff1f7b9fddf541d7dd44dd8e440ad399f` (`feat(repairs): offer one more beacon clock search when none found a clock`)
* `c42faf7796d9d91edc9ad7b34eb863cc7a852987` (`feat(eid_resolver): search a beacon clock when a tracker is silent at home`)
* `2315c905bcc191f1709151213998e2f7072b3772` (`docs: describe the automatic beacon clock search`)
* `302feaea3a5644ce5698545e6998374f600b025f` (`feat(eid_resolver): search after a new pairing date only while the tracker is at home`)

Local check results for the second commit (2026-12-08, Python 3.14.10, Home
Assistant 2026.10.4 from `poetry.lock`):

| Check | Result |
|:--|:--|
| `python -m pytest --cov -q` | 14648 passed, 31 skipped, 1 failed (German form of address in one new text); total coverage 87.74 % (floor 80 %). The text was corrected and the translation tests rerun (87 passed); the full suite was not rerun after that one-line change. |
| `python -m mypy --strict --install-types --non-interactive custom_components/googlefindmy tests script` | no issues in 779 source files |
| `python -m ruff check .` and `ruff format --check .` | clean |
| ruff, codespell, bandit, doctoc, translation sync and placeholder check, run one by one | passed |

Local check results for the third commit (2026-12-08, same environment):

| Check | Result |
|:--|:--|
| `python -m pytest --cov -q` | 14699 passed, 31 skipped, 1 failed (a guard that lists the modules allowed to set `ownerKeyVersion` on a message; the check builds a local registration for the decrypt path); total coverage 87.82 % (floor 80 %). The module was added to the guard's list with its reason and that test file rerun together with the new tests (154 passed); the full suite was not rerun after that change. |
| `python -m mypy --strict --install-types --non-interactive custom_components/googlefindmy tests script` | no issues in 782 source files |
| `python -m ruff check .` and `ruff format --check .` | clean |
| codespell, bandit, translation sync and placeholder check | passed |

Local check results for the fourth commit (2026-12-08, same environment):

| Check | Result |
|:--|:--|
| `python -m pytest --cov -q` | 14725 passed, 31 skipped; total coverage 87.84 % (floor 80 %) |
| `python -m mypy --strict --install-types --non-interactive custom_components/googlefindmy tests script` | no issues in 782 source files |
| `python -m ruff check .` and `ruff format --check .` | clean |
| codespell, bandit, translation sync and placeholder check | passed |

Local check results for commits five to eight (2026-12-08, same environment):

| Check | Result |
|:--|:--|
| `python -m pytest --cov -q` | 14796 passed, 31 skipped, 1 failed (a guard against ad-hoc config entry stubs in tests; the new test file built its entry by hand); total coverage 87.91 % (floor 80 %). The test file now uses the shared helper and was rerun with the guard (71 passed); the full suite was not rerun after that change. |
| `python -m mypy --strict --install-types --non-interactive custom_components/googlefindmy tests script` | no issues in 784 source files |
| `python -m ruff check .` and `ruff format --check .` | clean |
| codespell, translation sync and placeholder check | passed |
| Ninth commit: `tests/test_clock_auto_search.py` (80 tests) and the prose, stub and device-name guards; ruff, ruff format, codespell, mypy strict (784 files) | passed; the full suite was not run for it |

Not checked: Home Assistant 2026.11.x, real trackers, the CI of `upstream`,
and for the key check a live call (whether the device list returns the
derived keys and field 29 for a given tracker is not measured), and for the
fourth commit a live call (whether further trackers stand near the counter
of the first is not measured). The automatic search ran against test
doubles only: no live event, no real repair issue in the Repairs UI, and
the options dialog was not opened in a running Home Assistant.

## Decisions

| Date | Decision | Reason |
|:--|:--|:--|
| 2026-12-07 | Own fork, pull request to `jleinenbach`, live test of the fork before the pull request. | The fix has to be shown to work on real trackers first. |
| 2026-12-07 | First version is the action only. No automatic search; if one is built later, as an option that is off by default. | Decide after the live test shows the assumption holds. Superseded 2026-12-08. |
| 2026-12-08 | One automatic search per event, option on by default, a repeat only on request through a repair issue. | Decision of the household after the live match: a shifted clock is otherwise found only when somebody notices the tracker and calls the action. |
| 2026-12-08 | A `pair_date` event counts a device the installation does not know yet as "no date remembered", limited to pairing dates of the last 30 days. | A tracker that is provisioned anew usually gets a new id, so "the date of a known device changed" would rarely happen; the age limit keeps a first start from searching for every device. |
| 2026-12-08 | The presence check of the `silent` event fails closed and applies to that event only. | An absent tracker must not raise it. For `pair_date` no presence is known without location polling; the limit is documented. Superseded the same day by the next row. |
| 2026-12-08 | A `pair_date` event is searched only while the same presence check holds, waits until its pairing date is more than 30 days old and then expires without a repair issue. | A foreign tracker in range started a two-hour search for a tracker that was away, ending in a repair issue nobody could act on. Cost: a device without a fresh own report is never searched automatically. |
| 2026-12-07 | Search range is `now - pair_date + 1 day` down to 0. | Covers a clock that resumed at a saved value, one that restarted at 0, and one that runs somewhat fast. Superseded 2026-12-08. |
| 2026-12-08 | Search nearest to the expectation first, down to 0 and three years ahead by default; reach and time budget are options. | The first live test found nothing behind; a clock that keeps counting across a new provisioning lies ahead. Three years are about 92 000 windows, about a minute on the live host. |
| 2026-12-08 | The search thread sleeps briefly every 2 ms of work. | A search may now run for an hour; without the pauses every event loop wake-up waits about 5 ms for the interpreter lock (measured), with them 0.4 ms, for 13 % of the search rate. |
| 2026-12-08 | A search also starts at a counter hint and at the stored anchors carried forward to now, each with the reach of the call to either side; the stretches are bounded and take turns. | One clock was found 78 years ahead, which only a search of the whole counter reaches. A single range up to the farthest centre would make every search that finds nothing walk most of the counter. |
| 2026-12-07 | The anchor is stored in a file of its own, not in the lock file. | A lock expires after 90 minutes without a sighting; the anchor must outlive that, and an older release finds its lock file unchanged. |
| 2026-12-07 | Live switch by replacing the files of `custom_components/googlefindmy` in place, keeping the config entry. | Unique ids and device identifiers contain the config entry id; a new entry would create new entities and devices and need a new Google login. |

## Not done, on purpose

* No automatic repeat of a search that found nothing; one more only on
  request through the repair issue.
* No presence check for a search requested through the repair issue: the
  issue exists only after a search at home, and the user asks for it.
* The rotation periods 900 s and 3600 s of the phone heuristic are not
  searched; the resolver does not build them for a tracker either.
* Which tracker model keeps its clock across a new provisioning is not
  written into the docs before a live match confirms it.
* The diagnostics download does not list the stored anchors yet.

## Local environment notes

* Home Assistant does not run natively on Windows (`fcntl`), so the test
  suite runs in a Linux container with the repository bind-mounted and the
  Poetry environment in a volume. The container needs `git`, and pytest has
  to descend from PID 1: started through `docker exec` one test of
  `tests/test_chrome_driver.py` fails because the process ancestry ends at
  PID 0.
* The working tree uses LF line endings (`core.autocrlf=input`, local
  setting of this checkout).
