# Adversary Simulation Test Suite

Manual developer UAT harness for validating AndroDR's detection against
real malware and synthetic adversary artifacts.

## Prerequisites

- **Linux host**
- **ANDROID_HOME** set, `adb` on PATH
- **Emulator** running (`Medium_Phone_API_36.1` recommended)
- **AndroDR debug build** installed: `./gradlew installDebug`
- **python3 with PyYAML**: `pip3 install pyyaml`
- **MalwareBazaar API key** (optional — only for Track 1 & 2):
  set `MALWAREBAZAAR_API_KEY` env var (free at https://bazaar.abuse.ch)
- **7z** for MalwareBazaar ZIPs: `sudo apt install p7zip-full`

## Modes

### Regression (default)
Sequential per-scenario install→scan→diff→cleanup:
```bash
./test-adversary/run.sh emulator-5554              # interactive (pauses per scenario)
./test-adversary/run.sh --no-pause emulator-5554   # unattended
```

### Load (interactive exploration)
Install all selected samples, scan once, explore manually:
```bash
./test-adversary/run.sh --load emulator-5554
./test-adversary/run.sh --load --profile pegasus emulator-5554
./test-adversary/run.sh --load --track 1,3 --risk high emulator-5554
./test-adversary/run.sh --load --random 5 emulator-5554
```
Press ENTER when done to clean up.

### Guided (hybrid walkthrough)
Install, scan, then guided category-by-category review with assertions:
```bash
./test-adversary/run.sh --guided emulator-5554
./test-adversary/run.sh --guided --profile journalist emulator-5554
```

## Selection Filters

All modes accept the same filters:

| Flag | Example | Effect |
|------|---------|--------|
| `--profile` | `--profile pegasus` | Select scenarios from a named profile |
| `--track` | `--track 1,3` | Filter by track number |
| `--risk` | `--risk high,medium` | Filter by risk level |
| `--only` | `--only cerberus_banker` | Select specific scenarios (overrides all) |
| `--random` | `--random 5` | Weighted random sample (high-risk favored) |

Filters compose as intersection. `--only` overrides all other filters.

## Profiles

| Profile | Description | Tracks |
|---------|-------------|--------|
| `pegasus` | NSO Group Pegasus mercenary spyware | 3, 4 |
| `predator` | Intellexa Predator | 3, 4 |
| `graphite` | Paragon Graphite | 3, 4 |
| `journalist` | Journalist/activist threat model | 2, 3, 4 |
| `banking` | Banking trojan landscape | 1 |
| `stalkerware` | Commercial stalkerware | 2 |
| `intel_integrity` | Signed intel releases refused (#238) | 6 |
| `full` | All scenarios | all |

## Test Tracks

| Track | Source | Scenarios |
|-------|--------|-----------|
| 1 | MalwareBazaar | Commodity RATs and banking trojans |
| 2 | MalwareBazaar | Stalkerware |
| 3 | Synthetic fixtures | Mercenary spyware simulation |
| 4 | Device state | CVE vulnerability detection |
| 5 | Nothing | Benign baseline |
| 6 | Local rules server | Signed intel releases: unsigned, tampered, rolled back, mismatched |

Track 3 and 4 run without MalwareBazaar credentials.

## Signed intel releases (track 6)

Each `intel_release` scenario serves a rules-repo tree from this host and checks that the
debug build refuses it, fail-closed, with the right `feed_health` reason, and does not raise
androdr-114 on the first occurrence. Every integrity reason (`signature_invalid`,
`rollback_refused`, `release_mismatch`) alarms only once it is re-observed at least 1 h after it began, because per-file
CDN caching after a legitimate publish can briefly produce each of them:

| Scenario | Served | Reason | androdr-114 |
|---|---|---|---|
| `intel_release_unsigned` | `release.json.sig` missing | `release_unreachable` | no |
| `intel_release_tampered` | one byte of `release.json` changed | `signature_invalid` | no (first hour) |
| `intel_release_rollback` | first signed release (ed930cc), below the build floor | `rollback_refused` | no (first hour) |
| `intel_release_mismatch` | `rules.sha256` differs from the signed hash | `release_mismatch` | no (first hour) |

`intel-release.py` builds each tree from the pinned submodule (`git submodule update --init`;
only the rollback release is a committed fixture, `fixtures/intel/rollback/`). Nothing is
signed. `run.sh` points the debug build at `http://127.0.0.1:18765/` with
`adb reverse` and the debug-only property `debug.androdr.rules_base_url` (release builds have
no such override), loads the pinned release first, then the variant, then scans. The
assertions run on the report plus the refresh's status lines (remote rule count, critical
feeds' `feed_health` reason).

Regression mode only (`--load`/`--guided` skip them), run last, since each one force-stops
the app (the DNS VPN stops) and leaves it without remote rules until its next refresh:
```bash
./test-adversary/run.sh --no-pause --profile intel_integrity emulator-5554
```
If interrupted: `adb shell setprop debug.androdr.rules_base_url "''"` and
`adb reverse --remove tcp:18765`.

## Cleanup

If `--load` or `--guided` is interrupted before you press ENTER:
```bash
./test-adversary/cleanup.sh emulator-5554
```

## Expected Failures

Scenarios tagged with `roadmap_issue` test detectors not yet implemented.
These print `EXPECTED FAIL (roadmap #N)`.

## Building Fixture APKs

```bash
cd test-adversary/fixtures/mercenary
./build-fixtures.sh
```

Update `manifest.yml` SHA256 hashes with the printed values.

## Adding New Scenarios

1. Add entry to `manifest.yml` with `id`, `source`, `risk`, `technique`, `tactic`, and `expected_patterns`
2. Create `fixtures/expected/<id>.patterns` with one grep pattern per line
3. If `source: fixture`, build the APK and add to `fixtures/mercenary/`
4. Add to relevant profiles in the `profiles` block
