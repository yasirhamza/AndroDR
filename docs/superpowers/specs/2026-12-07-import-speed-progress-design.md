# Import speed, progress and background run — design

Issue: #490. Status: approved by owner 2026-12-07, with the foreground service dropped (owner ruling below).

## Why

The owner's intrusion-log export from the Fold has 2.2 million records covering 3.5 months. Importing it takes about 30 minutes (emulator estimate: about 1,100 records a second on a debug build). Each Advanced Protection export contains every earlier day again, so the export grows daily and almost every record of each import is already stored: 1.96 million of 2.2 million in the owner's last import.

While an import runs:
- the screen shows only a spinner and "Analyzing file…";
- the job lives in the screen's `viewModelScope`, so pressing Back cancels it, and so does Android closing the app in the background.

The owner chose all three remedies: make it faster, show real progress, and keep it running when the user leaves the app.

## Evidence (simpleperf, emulator, debug build, re-import of 50,000 stored records)

| Where | CPU |
|---|---|
| `TelemetryStore.persistChunk` (store write) | 46% |
| ↳ `prepare`, of which `keyedFactKey` → `hex` (`String.format` per byte) | 29% (hex alone 16%) |
| ↳ `factIds`: `insertIgnore` of facts that exist, then `idsFor` | 10% |
| ↳ body and observation inserts | ~12% |
| Rule evaluation + parsing | ~14% |
| GC (`HeapTaskDaemon`) | 9% |

RenderThread time (22%) is the emulator's GL pipe drawing the spinner; it is not counted.

## Goals

1. **Speed.** Imports become at least 1.5× faster on the owner's real log, with byte-identical stored data. Measure on the emulator before and after, and on the F916B if it is unlocked. *Status (2026-12-10):* met on a synthetic 50,000-record log on the emulator (re-import 2.3×, fresh 1.6×; see Measured results). The owner's real log and the F916B have not been measured yet; both remain open.
2. **Progress.** While an import runs, the user sees:
   - a determinate progress bar;
   - records processed;
   - time elapsed and an estimate of time left;
   - a Cancel button.
3. **Leaving the screen.** An import continues when the user leaves the import screen. Returning shows the live progress or the result.

## Non-goals

- Skipping already-imported days, or not re-evaluating them. Re-checking old traffic against today's rules is how a newly published threat domain gets found in last month's log. Rules and parsing are about 14% of the time, so skipping them would not be the big win.
- Parallel writers. The scan lock and SQLite have a single writer by design.
- A foreground service or notification for imports. Owner ruling (2026-12-07): no background task. While the DNS VPN runs, its foreground service keeps the process alive. With the VPN off, Android may stop a backgrounded import, which is then abandoned as below.
- Resuming an import after process death. Such an import is abandoned exactly as today: the writer session never finishes, and the existing startup sweep cleans it up. The previous import survives.

## Anti-goals

- Any change to stored keys or hashes. Existing stores must deduplicate against new imports exactly as before.
- A progress figure that can go backwards, or a time-left estimate that swings wildly.
- Losing the previous import when the user cancels.

## Approaches considered

1. **Chosen:** remove waste in the store write and keep the pipeline. Add byte-based progress (as built: compressed bytes read over the file size; see B). Move the job into an app-scoped controller so leaving the screen does not cancel it. (A foreground service was proposed; the owner dropped it.)
2. Incremental import that skips days already stored. Rejected: see the first non-goal.
3. A foreground service (plain or WorkManager) with a progress notification. Dropped by the owner: the VPN already keeps the process alive, and it would add two permissions and a Play declaration.

## Design

### A. Speed (store layer; applies to every scan type)

- **A1. Hex encoding.** `TelemetryStore.hex` becomes a lookup-table encoder with lowercase output identical to `"%02x".format` for every byte value. A test checks equality for all 256 byte values, and a pinned golden fact key.
- **A2. Skip work for facts that exist.** `persistChunk` first computes each record's canonical JSON, `bodyHash` and `factKey` (the occurrence counter advances in the same order as today). *As built (ruling R3):* inside the transaction every fact is still offered to `INSERT OR IGNORE`, as before, because an ignored insert still uses up a fact id (AUTOINCREMENT; pinned by `TelemetryStoreReimportTest`), so offering only the missing ones would change the ids later facts get. The encoding (codec plus deflate) and the body insert are skipped for facts that already exist; only records whose fact is new are encoded and have their body inserted.

  `ChunkResult` must stay identical in every field, including:
  - `isNew` for a key that appears twice in one chunk: the first occurrence is new, later ones are not;
  - `alreadyStored` and `duplicatesDropped`;
  - the `liveEvents` path.

  An equivalence test runs the old and new paths over fixtures: fresh, re-import, duplicates within a chunk, id-less records, and live events. It asserts equal `ChunkResult`s and equal database contents.
- **A3.** After A1 and A2, re-profile. Fix any new top hotspot only if it is a similar pure waste; otherwise stop.

### B. Progress

- **Total.** The file's size in compressed bytes: the provider's `OpenableColumns.SIZE`, falling back to `AssetFileDescriptor.length` when the query has no size or fails (`ImportArchive.fileSize`). If the size is unknown, show an indeterminate bar with a record count, and no time left.
- **Done.** Compressed bytes read from the file, counted by a `CountingInputStream` around the raw stream, before buffering and inflation. Bytes skipped count too. The value never decreases and is capped at the total. If more bytes are read than the reported total, the total is wrong: for the rest of that import the bar is indeterminate and no time left is shown (never a smaller number).
- **Size lookup.** The provider's size query gets 3 s (`FILE_SIZE_TIMEOUT_MS`). The import only awaits it, so a provider that never answers (a binder call ignores interrupts) costs 3 s and an unknown total, and its `CancellationSignal` is cancelled.
- *As built (2026-12-10):* the first plan counted decompressed bytes against the central directory's decompressed sizes. Counting the raw stream needs no central-directory read, works the same for bug reports and intrusion logs, and covers every byte the analyzer reads, including entries it skips. It is the same fraction of the work to within the compression ratio's variation between entries.
- **Phases.** "Importing…" (determinate), then "Finishing up…" (indeterminate) for session finish and correlation. After an accepted cancel, "Stopping…" (indeterminate, no Cancel) until the import has unwound.
- **Time left.** Shown only after 5% or 15 seconds, whichever comes later. It is smoothed (rate over a trailing window, never more than one update a second) and rounded ("about 12 min left", "less than a minute left").
- **Updates** are throttled to at most 4 a second.
- **Bug-report imports** use the same UI. They get determinate progress if the analyzer can report bytes cheaply; otherwise they keep the indeterminate bar with the phase text. *As built:* determinate. The main section pass, which reads the whole report, is counted; the pre-pass and the raw-module pass re-read the file and are not counted, so the bar cannot overshoot.
- **Cancel** asks for confirmation ("Stop this import? Nothing from it will be saved; your previous import stays."), then cancels the job. A cancel is accepted until the import's commit starts; the screen shows "Stopping…" at once, and a bug-report read stops at its next section. A test confirms that cancellation aborts the writer session and leaves the previous import intact.

### C. App-scoped job

- **`ImportController`** (Hilt `@Singleton`, application scope) owns the job and exposes `StateFlow<ImportState>`:
  - `Idle`;
  - `Running(progress)`;
  - `Done(scanId, card, artifact, intrusionStats)`: only the small summary the screen shows, never the analysis or its telemetry;
  - `Failed(message, previous)` and `Cancelled(previous)`, where `previous` is the last `Done`. Nothing of a failed or cancelled import is saved, so the screen keeps showing the previous import, as the cancel dialog promises.
- The screen reads the shown import's scan back from the store by `scanId`, so a scan deleted in History since shows no card or findings and cannot be exported. After process death nothing is shown (the controller starts `Idle`).
- `BugReportViewModel` observes the controller and no longer owns the coroutine, so leaving the screen (Back, other tabs) does not cancel the import.
- The preflight dialog stays in the ViewModel and hands the confirmed `Uri` to the controller.
- The URI's transient read grant lives as long as the process, and the job runs in the same process.
- No new service, permission or manifest entry.

## Owner follow-ups (not code)

None. No permission, Play declaration or privacy-policy change.

## Testing

- Unit tests: A1 and A2 equivalence; progress arithmetic (monotonic, capped, unknown total, time-left gating); controller state machine; cancellation leaving the previous import intact.
- On device:
  - Owner's real log on the emulator: time before and after, and a re-profile.
  - Leave the screen mid-import and come back.
  - Cancel from the screen.
  - Clean install on the F916B.
- The release battery applies before the next release.

## Left to the builder

- Exact UI layout of the progress card, following the existing import cards.
- Throttling and averaging-window constants, within the limits above.

## Measured results (2026-12-10)

The measurement is synthetic. The owner's real log was not available, so the numbers come from `intrusion_test.zip`: 2 days, 50,000 records (40,000 DNS and 10,000 security events). Setup: emulator `emulator-5554` (API 37, x86_64, 4 cores), debug builds of `main` (e275b3ea) and this branch, both `com.androdr.debug`.

Method: for each build, clear the app's data, open the import screen, wait until the app has been idle for 10 seconds, import the file (fresh), then import it again (re-import). Each import is timed from the activity's resume after the file picker closes to the last moment the app's process was busy (CPU sampled every 0.25 s). Three runs per build; the table gives the median.

| Case | `main` runs (s) | `main` median | Branch runs (s) | Branch median | Speed-up |
|---|---|---|---|---|---|
| Re-import (50,000 already stored) | 21.7, 19.0, 18.7 | 19.0 | 8.1, 8.1, 8.5 | 8.1 | **2.3×** |
| Fresh import (50,000 new) | 22.7, 25.6, 23.2 | 23.2 | 13.6, 14.1, 15.5 | 14.1 | 1.6× |

- The re-import goal (1.5×) is met on this synthetic log: about 2,600 records a second on `main`, about 6,200 on the branch.
- Fresh imports did not get slower, although encoding now runs inside the write transaction. They are faster, because the hex encoder (A1) is used on every record.
- The emulator is noisy. An earlier batch, timed with a shorter idle wait, had branch fresh imports of 13.5, 17.1 and 24.4 s. All valid runs pooled give the same picture: re-import medians 18.7 s against 8.5 s (2.2×), fresh 23.8 s against 14.1 s (1.7×).
- Times taken under simpleperf are not comparable with these: a debuggable app runs interpreted while profiled.
- Re-profile (A3), branch re-import under simpleperf: the profile holds a third of the CPU samples it held before (9,987 against 30,417 in 40 s). `persistChunk` is still the largest item (51% of the smaller total). Inside it, `factIds` takes 22% (offering every fact to `INSERT OR IGNORE`, kept on purpose so fact ids stay the same), `prepare` 19% (canonical JSON and `h128`), and observation inserts 10%. Rule evaluation takes 15%, parsing 14%, GC 9%. `hex` is under 1% (it was 16%), and the codec (5% before) no longer runs on a re-import. None of these is pure waste of the A1 kind, so A3 stops here.
