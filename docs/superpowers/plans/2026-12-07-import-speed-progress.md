# Import Speed and Progress Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make artifact imports (above all intrusion logs) at least 1.5× faster with byte-identical stored data, show real progress with time left and Cancel, and keep an import running when the user leaves the screen.

**Architecture:**
- **Store layer.** Two pure-waste removals in `TelemetryStore`: hex encoding, and skipping the encoding of facts that already exist.
- **Progress tracker.** A pure `ImportProgressTracker` is fed compressed bytes read (a counting wrapper around the content-resolver stream) and records parsed.
- **App-scoped controller.** An `ImportController` modelled on `PrivacyScanRunner` owns the job; `BugReportViewModel` observes it.

**Tech Stack:** Kotlin, coroutines/StateFlow, Room, Hilt, Jetpack Compose, Robolectric + JUnit4 unit tests.

**Spec:** `docs/superpowers/specs/2026-12-07-import-speed-progress-design.md`

## Global Constraints

- Stored keys and hashes must not change. `TelemetryStore` fact keys, body hashes and `ChunkResult` values must be byte-identical before and after, for fresh imports, re-imports, live scans and id-less records.
- Add no new permission, service, manifest entry or dependency (owner ruling 2026-12-07: no background task).
- The progress fraction never decreases and is capped at 1.0. An unknown total (provider gives no size) means an indeterminate bar, a record count, and no time left.
- Show time left only after 5% **and** 15 s, whichever comes later. Smooth it over a trailing window, update the text at most once a second, and round it: "less than a minute left", "about N min left", "about H h M min left".
- Update the screen at most 4 times a second.
- Cancel asks for confirmation ("Stop this import? Nothing from it will be saved; your previous import stays."). Cancelling aborts the writer session, and the previous import survives.
- Leaving the import screen (Back, tabs, rotation) never cancels an import.
- All user-visible text goes in `strings.xml`. Every fixed mistake gets a regression test (CLAUDE.md regression policy). detekt and lint must stay clean.

**Progress source (refines spec §B).** Done = **compressed bytes consumed from the content-resolver stream**; total = the file's size (`OpenableColumns.SIZE`, falling back to `AssetFileDescriptor.length`; unknown if both are missing or negative). This counts skipped ZIP entries automatically. Task 7 records this refinement in the spec.

## Review Focus

1. **Cloud providers that report no size**, such as Drive: the bar is indeterminate, there is no time left, a record count is shown, and nothing crashes. Pinned in Task 3 (`unknown total`) and Task 4 (`size unknown`).
2. **The screen is recreated mid-import** (rotation, leaving and returning): the new ViewModel shows the running progress, not "No analysis yet", and does not start a second job. Pinned in Task 5.
3. **A second file is picked while an import runs:** it is refused and nothing starts. Pinned in Task 5.
4. **Cancel during "Finishing":** the import ends either fully saved or fully aborted, and the previous import is intact either way. Pinned in Task 5.
5. **The same fact key twice in one chunk**, and an id-less record that repeats (occurrence counter): counts and keys are identical after the store change. Pinned in Task 2.

---

### Task 1: Lookup-table hex in TelemetryStore

**Files:**
- Modify: `app/src/main/java/com/androdr/data/store/TelemetryStore.kt:240` (`hex`)
- Test: `app/src/test/java/com/androdr/data/store/TelemetryStoreHexTest.kt`

**Interfaces:** Produces `internal fun hex(hash: ByteArray): String` in `TelemetryStore.Companion` (made `internal` for the test), lowercase, two characters per byte.

- [ ] **Step 1: Write the failing test**

```kotlin
class TelemetryStoreHexTest {
    @Test fun `hex matches String format for every byte value`() {
        val all = ByteArray(256) { it.toByte() }
        assertEquals(all.joinToString("") { "%02x".format(it) }, TelemetryStore.hex(all))
    }
    @Test fun `hex of an empty array is empty`() = assertEquals("", TelemetryStore.hex(ByteArray(0)))
}
```

Also add a golden test to `TelemetryStoreTest`: `keyed fact key is pinned`. Persist one DNS record with `sourceEventKey = "k1"` and assert its stored `factKey` hex equals a literal captured from the **current** code. Capture the literal before changing `hex`.

- [ ] **Step 2: Run it.** `./gradlew testDebugUnitTest --tests 'com.androdr.data.store.TelemetryStoreHexTest'`. Expected: it fails to compile (`hex` is private).
- [ ] **Step 3: Implement.** Use a `CharArray` of size `2 * n`, filled from a 16-character `"0123456789abcdef"` table using `(b.toInt() shr 4) and 0xF` and `b.toInt() and 0xF`, then `String(chars)`.
- [ ] **Step 4: Run the new test and all of `TelemetryStoreTest`.** Expected: PASS, golden key unchanged.
- [ ] **Step 5: Commit.** `perf(store): table-driven hex for fact keys (#490)`

### Task 2: Skip encoding for facts that already exist

**Files:**
- Modify: `app/src/main/java/com/androdr/data/store/TelemetryStore.kt:73-147` (`persistChunk`, `prepare`, `factIds`)
- Test: `app/src/test/java/com/androdr/data/store/TelemetryStoreReimportTest.kt`

**Interfaces:** `persistChunk`'s signature and `ChunkResult` are unchanged.

- [ ] **Step 1: Write characterization tests, green on the current code.** Each one asserts the full `ChunkResult` (every field, arrays by content) and the row counts of `telemetry_record`, `record_body` and `scan_observation` (use the fixture's DAOs). Cases:
  - `fresh import`: 1,200 network records, so more than one `ChunkedScanWriter.CHUNK_SIZE` if that is ≤ 1,000; otherwise use `CHUNK_SIZE + 200`.
  - `re-import under a new scan`: same records, scan 2, different `capturedAt`. Every record is `alreadyStored`, `newFacts = 0`, and no new body or fact rows appear.
  - `same key twice in one chunk`: the first occurrence is `isNew`, the second is not; `duplicatesDropped` counts the dropped observation.
  - `id-less repeated record`: two identical records with no `sourceEventKey` get distinct fact keys (occurrence counter); on re-import with a fresh counter, both are found.
  - `live events`: `live = true` with a COMPLETE earlier scan that observed the fact gives the same `skip` behavior.

  Capture the expected numbers by running each test against the **current** code first, then hard-code them.
- [ ] **Step 2: Run them.** Expected: PASS on the unchanged code. If one fails, the test is wrong; fix the test, not the store.
- [ ] **Step 3: Refactor.**
  - `prepare` becomes an identity step: canonical JSON, `bodyHash`, `factKey` (same counter calls in the same order), `TelemetryFact`, `isEvent`, `strippedKeys`. It does no encoding.
  - Inside the transaction:
    1. `existing = chunkedIn(distinct keys) { facts.idsFor(service, it) }`.
    2. For records whose key is not in `existing`, take the first occurrence per key, encode it (`codec.encode(...)`), then `bodies.insertIgnore` the distinct new bodies and `facts.insertIgnore` the new facts. A new fact may reuse an existing body hash, which `insertIgnore` keeps correct.
    3. Ids for new facts come from the insert results, or from a second `idsFor` for keys whose insert returned -1.
    4. `isNew[i]` is true only for the first occurrence of a key that was inserted.
  - `liveObservedEvents` and `writeObservations` are unchanged.
- [ ] **Step 4: Run the characterization tests, then all of `TelemetryStoreTest`, `TelemetryRetentionTest` and `TelemetryReaderTest`.** Expected: PASS with identical numbers.
- [ ] **Step 5: Commit.** `perf(store): skip encoding records whose fact is already stored (#490)`

### Task 3: ImportProgressTracker (pure)

**Files:**
- Create: `app/src/main/java/com/androdr/scanner/ImportProgress.kt`
- Test: `app/src/test/java/com/androdr/scanner/ImportProgressTrackerTest.kt`

**Interfaces (produces):**

```kotlin
enum class ImportPhase { READING, FINISHING }
data class ImportProgress(
    val phase: ImportPhase, val bytesRead: Long, val totalBytes: Long?, val records: Long,
    val elapsedMs: Long, val fraction: Float?, val timeLeftMs: Long?,
)
class ImportProgressTracker(totalBytes: Long?, clock: () -> Long) {
    fun onBytes(n: Long)        // adds n (ignores n <= 0)
    fun onRecord()
    fun finishing()
    fun snapshot(): ImportProgress
}
const val TIME_LEFT_MIN_FRACTION = 0.05f
const val TIME_LEFT_MIN_ELAPSED_MS = 15_000L
const val TIME_LEFT_WINDOW_MS = 30_000L
```

`totalBytes` that is ≤ 0 counts as unknown. `fraction` is `min(1, bytes/total)` and never decreases. In `FINISHING`, `fraction` is null (indeterminate) and `timeLeftMs` is null. `timeLeftMs` comes from the byte rate over the trailing `TIME_LEFT_WINDOW_MS`, which needs samples kept at most once a second.

- [ ] **Step 1: Write failing tests.**
  - `fraction is capped and monotonic`: `onBytes` past the total gives 1.0.
  - `unknown total gives null fraction and null time left`, with `records` still counted.
  - `no time left before 5 percent`: at 4% and 60 s, null.
  - `no time left before 15 seconds`: at 50% and 10 s, null.
  - `time left from steady rate`: total 1,000,000, 10,000 bytes/s for 40 s, so `timeLeftMs` is within ±1 s of 60,000.
  - `finishing is indeterminate`.
- [ ] **Step 2: Run.** Expected: FAIL (the class doesn't exist yet).
- [ ] **Step 3: Implement** so the tests pass.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Add `fun timeLeftText(res: Resources, ms: Long): String`** in `app/src/main/java/com/androdr/ui/bugreport/ImportProgressText.kt`.
  - Strings: `import_time_left_under_minute` = "less than a minute left"; `import_time_left_minutes` (plural) = "about %d min left"; `import_time_left_hours` = "about %1$d h %2$d min left".
  - Test it in `ImportProgressTextTest` (Robolectric) at 30 s, 90 s (gives "about 2 min left", rounding up), and 3,900 s ("about 1 h 5 min left").
- [ ] **Step 6: Commit.** `feat(import): progress tracker and time-left text (#490)`

### Task 4: Feed progress from the analyzers

**Files:**
- Create: `app/src/main/java/com/androdr/scanner/CountingInputStream.kt`
- Modify:
  - `IntrusionLogAnalyzer.kt` (`analyze`, the `onLine` hook)
  - `BugReportAnalyzer.kt:269`
  - `ScanOrchestrator.kt:370-425` (`analyzeArtifact`, `analyzeIntrusionLog`, `analyzeBugReport`)
  - `ImportArchive.kt` (add `fileSize`)
- Test: `CountingInputStreamTest.kt`, an addition to `IntrusionLogAnalyzerTest.kt`, and `ImportArchiveSizeTest.kt`

**Interfaces:**
- Consumes `ImportProgressTracker` (Task 3).
- Produces:
  - `class CountingInputStream(inner: InputStream, onBytes: (Long) -> Unit) : FilterInputStream`. It counts `read()`, `read(b, off, len)` and `skip`. Returns of -1 or 0 add nothing.
  - `suspend fun ImportArchive.fileSize(context: Context, uri: Uri): Long?`, which returns null when unknown.
  - `ScanOrchestrator.analyzeArtifact(uri: Uri, progress: ImportProgressTracker? = null)`. `progress` is passed down to both analyzers: bytes go through `CountingInputStream` around the `openInputStream` result, before buffering. The intrusion log calls `progress.onRecord()` from the existing `onLine` hook. `progress.finishing()` is called just before `session.finish()`.

- [ ] **Step 1: Write failing tests.**
  - `CountingInputStreamTest`: the counts for single reads, array reads, skip and EOF add up to exactly the input length.
  - `IntrusionLogAnalyzerTest`: `analyzeEntries reports one record per line`. Use 3 entries with 10 lines in total, a tracker with a fake clock, and assert `records == 10`.
  - `ImportArchiveSizeTest`: a size column of -1 gives null.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The existing `ensureActive` in `onLine` stays.
- [ ] **Step 4: Run them, plus all of `IntrusionLogAnalyzerTest`, `BugReportAnalyzerTest` and `ScanOrchestrator*Test`.** Expected: PASS.
- [ ] **Step 5: Commit.** `feat(import): count bytes and records during analysis (#490)`

### Task 5: App-scoped ImportController

**Files:**
- Create: `app/src/main/java/com/androdr/scanner/ImportController.kt`
- Modify: `app/src/main/java/com/androdr/ui/bugreport/BugReportViewModel.kt:150-255`
- Test: `ImportControllerTest.kt`, and updates to `BugReportViewModelImportTest.kt` and `BugReportViewModelIntrusionLogTest.kt`

**Interfaces (produces):**

```kotlin
sealed interface ImportState {
    data object Idle : ImportState
    data class Running(val progress: ImportProgress) : ImportState
    data class Done(val analysis: ScanOrchestrator.ArtifactAnalysis) : ImportState
    data class Failed(val message: String) : ImportState
    data object Cancelled : ImportState
}
@Singleton class ImportController @Inject constructor(
    private val orchestrator: ScanOrchestrator,
    @ApplicationScope private val scope: CoroutineScope,
    @ApplicationContext private val context: Context,
) {
    internal var clock: () -> Long = System::currentTimeMillis   // tests replace it

    val state: StateFlow<ImportState>
    fun start(uri: Uri): Boolean            // false when an import is already Running
    fun cancel()
    fun acknowledge()                       // Done/Failed/Cancelled -> Idle after the screen has shown it
}
```

- `start` creates a tracker with `ImportArchive.fileSize`, then launches the job in `scope`.
- While the job runs, it samples `tracker.snapshot()` into `state` every 250 ms.
- It maps exceptions to `Failed` using the ViewModel's existing message capping, moved here with `MAX_ERROR_MESSAGE_LEN`.
- It maps `CancellationException` from `cancel()` to `Cancelled`.

The ViewModel keeps the preflight logic. `analyzeUri` becomes `controller.start(uri)`. It derives `isAnalyzing`, `importCard`, `intrusionLogSummary`, `importScan`, `analyzedArtifact` and `errorMessage` from `controller.state`. A new ViewModel created during `Running` therefore shows the running progress.

- [ ] **Step 1: Write failing tests.** Use a fake orchestrator via MockK `coEvery { analyzeArtifact(any(), any()) }`, suspending on a `CompletableDeferred`.
  - `start while running returns false and launches nothing`.
  - `state goes Running then Done`.
  - `cancel gives Cancelled`.
  - `failure message is capped`.
  - ViewModel: `a new view model during a running import shows it running` (two ViewModels, one controller).
  - Integration (Robolectric, real store via `StoreFixture` + orchestrator test wiring as in `ScanOrchestrator*Test`): `cancelling an import keeps the previous import`. Complete import A, start import B, cancel mid-chunk, then assert A's observations and findings are unchanged and B left no scan.
  - `cancel during finishing ends either saved or aborted`: cancel right after `finishing()`, then assert the store holds B either completely or not at all, and A is intact.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the controller and the ViewModel changes.
- [ ] **Step 4: Run all `BugReportViewModel*` and `ImportController*` tests.** Expected: PASS.
- [ ] **Step 5: Commit.** `feat(import): app-scoped import job survives leaving the screen (#490)`

### Task 6: Progress card UI with Cancel

**Files:**
- Create: `app/src/main/java/com/androdr/ui/bugreport/ImportProgressCard.kt`
- Modify: `BugReportScreen.kt:164-190` (replace the spinner block) and `app/src/main/res/values/strings.xml`
- Test: `app/src/test/java/com/androdr/ui/bugreport/ImportProgressCardTest.kt` (Compose + Robolectric, following the existing UI tests' setup)

**Interfaces:** `@Composable fun ImportProgressCard(progress: ImportProgress, onCancel: () -> Unit)`. The ViewModel exposes `progress: StateFlow<ImportProgress?>` and `fun cancelImport()`.

**Card contents:**
- Title "Importing…". In FINISHING: "Finishing up…".
- A `LinearProgressIndicator`: determinate when `fraction != null`, otherwise indeterminate.
- A line "1,234,567 records · 12:34 elapsed", using the locale's grouping, and `m:ss`/`h:mm:ss` for elapsed.
- The time-left text when it isn't null.
- A "Cancel" `TextButton` that opens the confirmation `AlertDialog` (exact text in Global Constraints) with "Stop import" and "Keep importing".

- [ ] **Step 1: Write failing tests.**
  - The determinate bar shows its percentage semantics.
  - Unknown total shows records but no time left.
  - Finishing shows "Finishing up…".
  - Cancel → confirm calls `onCancel` once; Cancel → "Keep importing" calls nothing.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests, plus `./gradlew detekt lintDebug`.** Expected: PASS, clean.
- [ ] **Step 5: Commit.** `feat(import): progress card with time left and cancel (#490)`

### Task 7: Measure, re-profile, document

**Files:** modify the spec (progress-source refinement), `docs/ARCHITECTURE.md` (import section: controller and progress), and `docs/superpowers/specs/...` (measured results).

- [ ] **Step 1: Measure the import end to end on the emulator** (`emulator-5554`, debug build) with the owner's real log if provided, otherwise with `intrusion_test.zip`. Measure both a fresh import (`pm clear` first) and a re-import, for `main` vs this branch, and record the times. Re-profile with `simpleperf record --app com.androdr.debug -g -f 1000`.
- [ ] **Step 2: Check the 1.5× goal on the re-import case.** If it's missed, apply spec §A3: fix only a new top hotspot that is pure waste, under the same test-first steps, or report the shortfall.
- [ ] **Step 3: On the device:**
  - Leave the screen mid-import and return: progress is still shown.
  - Rotate the screen.
  - Cancel, then confirm the previous import is still listed.
  - Unknown size, by importing from a provider without a size column if one is available; otherwise rely on the unit test.
- [ ] **Step 4: Update the docs** and commit `docs: import progress and measured speed-up (#490)`.
- [ ] **Step 5: Run the full local gate:** `./gradlew testDebugUnitTest detekt lintDebug`. Expected: PASS.
