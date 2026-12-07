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

1. **Speed.** Imports become at least 1.5× faster on the owner's real log, with byte-identical stored data. Measure on the emulator before and after, and on the F916B if it is unlocked.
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

1. **Chosen:** remove waste in the store write and keep the pipeline. Add byte-based progress from the ZIP central directory that the storage preflight already reads. Move the job into an app-scoped controller so leaving the screen does not cancel it. (A foreground service was proposed; the owner dropped it.)
2. Incremental import that skips days already stored. Rejected: see the first non-goal.
3. A foreground service (plain or WorkManager) with a progress notification. Dropped by the owner: the VPN already keeps the process alive, and it would add two permissions and a Play declaration.

## Design

### A. Speed (store layer; applies to every scan type)

- **A1. Hex encoding.** `TelemetryStore.hex` becomes a lookup-table encoder with lowercase output identical to `"%02x".format` for every byte value. A test checks equality for all 256 byte values, and a pinned golden fact key.
- **A2. Skip work for facts that exist.** `persistChunk` first computes each record's canonical JSON, `bodyHash` and `factKey` (the occurrence counter advances in the same order as today). Inside the transaction it looks up the fact ids that already exist for the chunk's keys. Only records whose fact is missing are encoded (codec plus deflate) and have their body and fact inserted.

  `ChunkResult` must stay identical in every field, including:
  - `isNew` for a key that appears twice in one chunk: the first occurrence is new, later ones are not;
  - `alreadyStored` and `duplicatesDropped`;
  - the `liveEvents` path.

  An equivalence test runs the old and new paths over fixtures: fresh, re-import, duplicates within a chunk, id-less records, and live events. It asserts equal `ChunkResult`s and equal database contents.
- **A3.** After A1 and A2, re-profile. Fix any new top hotspot only if it is a similar pure waste; otherwise stop.

### B. Progress

- **Total.** The sum of decompressed entry sizes from the ZIP central directory (`ImportArchive.centralDirectory`, already read by the preflight). If the total is unknown (non-seekable provider, unknown entry size), show an indeterminate bar with a record count, and no time left.
- **Done.** Decompressed bytes consumed from the entries the parser reads, counted by a wrapper around each entry stream. Entries that are skipped still count when skipped. The value never decreases and is capped at the total.
- **Phases.** "Reading and checking" (determinate), then "Finishing" (indeterminate) for session finish and correlation.
- **Time left.** Shown only after 5% or 15 seconds, whichever comes later. It is smoothed (rate over a trailing window, never more than one update a second) and rounded ("about 12 min left", "less than a minute left").
- **Updates** are throttled to at most 4 a second.
- **Bug-report imports** use the same UI. They get determinate progress if the analyzer can report bytes cheaply; otherwise they keep the indeterminate bar with the phase text.
- **Cancel** asks for confirmation ("Stop this import? Nothing from it will be saved; your previous import stays."), then cancels the job. A test confirms that cancellation aborts the writer session and leaves the previous import intact.

### C. App-scoped job

- **`ImportController`** (Hilt `@Singleton`, application scope) owns the job and exposes `StateFlow<ImportState>`: `Idle`, `Running(progress)`, `Done(scanId, summary)`, `Failed(message)`, `Cancelled`.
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
