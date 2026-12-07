# Fork status (dotC0Re/GoogleFindMy-HA)

This file lives on the branch `fork/status` only. It records the state of
work in this fork and the decisions behind it. It is not part of any pull
request; keep it off feature branches.

Last update: 2026-12-07.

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
assumption: a battery change set the tracker's clock back, so its EIDs lie
outside the resolver's windows around the pairing date. Not measured yet;
the live test decides.

What the branch adds (one commit on top of `main`, see `COMMIT` below):

* Action `googlefindmy.recover_beacon_clock` (administrators only, returns a
  response, sends nothing). It compares the advertisements that matched no
  device with one tracker's key for every rotation boundary from one day
  past `now - pair_date` down to 0.
* A match is stored as a clock anchor (`googlefindmy_eid_clock_anchors`) and
  becomes a time basis `clock_anchor` beside `pair_date`; the regular
  lookup and lock take over from there.
* Documentation: `docs/FMDN.md` section S3.3.1.

State:

| Step | State |
|:--|:--|
| Design reviewed | Done 2026-12-07 |
| Implementation, tests, local checks | Done 2026-12-07 (results below) |
| Pushed to `origin` | Done |
| Live test | Open; waits for the household's go-ahead |
| Pull request to `upstream` | Open; only after a successful live test and explicit approval |

COMMIT: `210205c791ca9f2c48db3ff93844cf11106e385c` (`feat(eid_resolver): recover a tracker's shifted beacon clock`).

Local check results for that commit (2026-12-07, Python 3.14.10, Home
Assistant 2026.10.4 from `poetry.lock`):

| Check | Result |
|:--|:--|
| `python -m pytest --cov -q` | 14585 passed, 31 skipped, 0 failed; total coverage 87.69 % (floor 80 %) |
| `python -m mypy --strict --install-types --non-interactive custom_components/googlefindmy tests script` | no issues in 779 source files |
| `python -m ruff check .` and `ruff format --check .` | clean |
| `pre-commit run --all-files` (mypy and pytest run separately, above) | all hooks passed |

Not checked: Home Assistant 2026.11.x, real trackers, the CI of `upstream`.

## Decisions

| Date | Decision | Reason |
|:--|:--|:--|
| 2026-12-07 | Own fork, pull request to `jleinenbach`, live test of the fork before the pull request. | The fix has to be shown to work on real trackers first. |
| 2026-12-07 | First version is the action only. No automatic search; if one is built later, as an option that is off by default. | Decide after the live test shows the assumption holds. |
| 2026-12-07 | Search range is `now - pair_date + 1 day` down to 0. | Covers a clock that resumed at a saved value, one that restarted at 0, and one that runs somewhat fast. |
| 2026-12-07 | The anchor is stored in a file of its own, not in the lock file. | A lock expires after 90 minutes without a sighting; the anchor must outlive that, and an older release finds its lock file unchanged. |
| 2026-12-07 | Live switch by replacing the files of `custom_components/googlefindmy` in place, keeping the config entry. | Unique ids and device identifiers contain the config entry id; a new entry would create new entities and devices and need a new Google login. |

## Not done, on purpose

* No automatic trigger for the search.
* Only the EIK series is searched, not the component series of
  multi-component devices (`docs/FMDN.md` S3.4.1).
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
