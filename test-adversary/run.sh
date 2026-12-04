#!/usr/bin/env bash
# test-adversary/run.sh — AndroDR adversary simulation test harness
# Usage: ./run.sh <emulator-serial>
# Prerequisites: Linux host, MALWAREBAZAAR_API_KEY set, emulator running with com.androdr.debug installed
set -euo pipefail

MODE="regression"
NO_PAUSE=false
SKIP_ISOLATION=true
PROFILE=""
TRACK_FILTER=""
RISK_FILTER=""
ONLY_FILTER=""
RANDOM_N=""

while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --no-pause) NO_PAUSE=true ;;
        --isolate) SKIP_ISOLATION=false ;;
        --load) MODE="load" ;;
        --guided) MODE="guided" ;;
        --profile) shift; PROFILE="$1" ;;
        --track) shift; TRACK_FILTER="$1" ;;
        --risk) shift; RISK_FILTER="$1" ;;
        --only) shift; ONLY_FILTER="$1" ;;
        --random) shift; RANDOM_N="$1" ;;
        *) echo "Unknown flag: $1" >&2; exit 1 ;;
    esac
    shift
done
SERIAL="${1:?Usage: $0 [--load|--guided] [--profile X] [--track N] [--risk high,medium] [--random N] [--only a,b] [--no-pause] <emulator-serial>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Longer than DnsLogBuffer's 2 s flush interval: injected DNS must be stored before a scan starts.
DNS_FLUSH_WAIT_S=5
MANIFEST="$SCRIPT_DIR/manifest.yml"
EXPECTED_DIR="$SCRIPT_DIR/fixtures/expected"
FIXTURE_DIR="$SCRIPT_DIR/fixtures/mercenary"

# Signed-release scenarios (source: intel_release, #238). The debug build fetches the default rules
# repo from INTEL_PROP's URL instead of GitHub (app/src/debug RulesRepoOverride, loopback only), and
# adb reverse carries that port to a server on this host. RULES_ROOT is the pinned submodule: its
# signed release is the one the debug build was built against.
INTEL_PORT=18765
INTEL_PROP="debug.androdr.rules_base_url"
INTEL_ACTION="com.androdr.ACTION_REFRESH_INTEL"
INTEL_FILE="androdr_last_intel.txt"
INTEL_REFRESH_TIMEOUT=240
RULES_ROOT="$SCRIPT_DIR/../third-party/android-sigma-rules"
INTEL_SERVER_PID=""
INTEL_USED=false

# Resolve adb from ANDROID_HOME if not on PATH
if command -v adb &>/dev/null; then
    ADB="adb -s $SERIAL"
elif [ -n "${ANDROID_HOME:-}" ] && [ -x "$ANDROID_HOME/platform-tools/adb" ]; then
    ADB="$ANDROID_HOME/platform-tools/adb -s $SERIAL"
else
    echo "ERROR: adb not found. Set ANDROID_HOME or add adb to PATH." >&2
    exit 1
fi
WORKDIR=$(mktemp -d /tmp/androdr-adversary-XXXXXX)

# ── A live blocklist domain (IOC decay) ──────────────────────────────────────
# Scenarios that need "a domain the app's blocklist holds" name the placeholder @LIVE_TIF_DOMAIN@, never
# one domain: indicators age out of the feed. It is filled here, from the feed the app itself downloads,
# into copies of the manifest and the expected patterns that the rest of the run reads.
LIVE_TIF_URL=$(grep -rhoE 'https://[^"]*hagezi[^"]*tif[^"]*\.txt' "$SCRIPT_DIR/../app/src/main/java" | head -1 || true)
LIVE_TIF_DOMAIN=""
if [ -n "$LIVE_TIF_URL" ]; then
    LIVE_TIF_DOMAIN=$(curl -fsSL --max-time 120 "$LIVE_TIF_URL" | python3 "$SCRIPT_DIR/live-indicator.py" || true)
fi
if [ -z "$LIVE_TIF_DOMAIN" ]; then
    echo "WARNING: no live blocklist domain could be picked; scenarios using @LIVE_TIF_DOMAIN@ will fail."
else
    echo "Live blocklist domain for this run: $LIVE_TIF_DOMAIN"
    mkdir -p "$WORKDIR/expected"
    sed "s/@LIVE_TIF_DOMAIN@/$LIVE_TIF_DOMAIN/g" "$MANIFEST" > "$WORKDIR/manifest.yml"
    for f in "$EXPECTED_DIR"/*.patterns; do
        sed "s/@LIVE_TIF_DOMAIN@/$LIVE_TIF_DOMAIN/g" "$f" > "$WORKDIR/expected/$(basename "$f")"
    done
    MANIFEST="$WORKDIR/manifest.yml"
    EXPECTED_DIR="$WORKDIR/expected"
fi

# Track results for summary
declare -A RESULTS

# Cleanup trap — always restore network, uninstall test APKs, and remove
# injected artifacts (files, properties, etc.) that adb_inject scenarios created.
INSTALLED_PACKAGES=()
INJECTED_SCENARIOS=()

cleanup() {
    echo ""
    echo ">>> Cleaning up..."
    for pkg in "${INSTALLED_PACKAGES[@]+"${INSTALLED_PACKAGES[@]}"}"; do
        $ADB uninstall "$pkg" 2>/dev/null || true
    done
    # Reverse every adb_inject scenario's cleanup commands from the manifest.
    # Without this, files like /data/local/tmp/.raptor persist across runs
    # and trip the spyware artifact rule on the next scan.
    for scenario_id in "${INJECTED_SCENARIOS[@]+"${INJECTED_SCENARIOS[@]}"}"; do
        while IFS= read -r cmd; do
            [ -z "$cmd" ] && continue
            $ADB $cmd </dev/null 2>/dev/null || true
        done < <(get_cleanup_cmds "$scenario_id")
    done
    # Point the debug build back at the real rules repo.
    if $INTEL_USED; then
        intel_reset
    fi
    # Restore network inside emulator
    if ! ${SKIP_ISOLATION:-true}; then
        $ADB shell svc wifi enable 2>/dev/null || true
        $ADB shell svc data enable 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# ── Preflight ─────────────────────────────────────────────────────────────────

echo "=== AndroDR Adversary Simulation ==="
echo ""

# Network isolation uses adb shell svc wifi/data disable — works on any host OS

# Check emulator online
if ! $ADB get-state 2>/dev/null | grep -q "device"; then
    echo "ERROR: Emulator $SERIAL not found or not online." >&2
    echo "Available devices:" >&2
    $ADB devices >&2
    exit 1
fi

# Check AndroDR installed
if ! $ADB shell pm list packages 2>/dev/null | grep -q "com.androdr.debug"; then
    echo "ERROR: com.androdr.debug not installed on $SERIAL." >&2
    exit 1
fi

# Check YAML parser (python3+PyYAML required for inject command extraction)
if ! python3 -c "import yaml" 2>/dev/null; then
    echo "ERROR: python3 with PyYAML required. Install: pip3 install pyyaml" >&2
    exit 1
fi

# Check 7z (needed for AES-encrypted MalwareBazaar ZIPs)
if ! command -v 7z &>/dev/null; then
    echo "WARNING: 7z not found — Track 1 & 2 downloads will fail. Install: sudo apt install p7zip-full"
fi

# Check MalwareBazaar key (only warn — not needed for fixture-only runs)
if [ -z "${MALWAREBAZAAR_API_KEY:-}" ]; then
    echo "WARNING: MALWAREBAZAAR_API_KEY not set — Track 1 & 2 scenarios will be skipped."
fi

echo "Preflight OK. Serial=$SERIAL"
echo ""

# Launch AndroDR and trigger threat database update (IOCs + CVEs)
echo "Launching AndroDR and updating threat databases..."
$ADB shell am start -n com.androdr.debug/com.androdr.MainActivity </dev/null >/dev/null 2>&1
sleep 5
$ADB shell am broadcast -a com.androdr.ACTION_UPDATE -n com.androdr.debug/com.androdr.debug.ScanBroadcastReceiver </dev/null >/dev/null 2>&1
echo "  Waiting for CVE + IOC download (up to 45s)..."
sleep 45
echo "Threat databases updated."
echo ""

# ── Scenario selection ───────────────────────────────────────────────────────

SELECTOR_ARGS="$MANIFEST"
[ -n "$PROFILE" ] && SELECTOR_ARGS="$SELECTOR_ARGS --profile $PROFILE"
[ -n "$TRACK_FILTER" ] && SELECTOR_ARGS="$SELECTOR_ARGS --track $TRACK_FILTER"
[ -n "$RISK_FILTER" ] && SELECTOR_ARGS="$SELECTOR_ARGS --risk $RISK_FILTER"
[ -n "$ONLY_FILTER" ] && SELECTOR_ARGS="$SELECTOR_ARGS --only $ONLY_FILTER"
[ -n "$RANDOM_N" ] && SELECTOR_ARGS="$SELECTOR_ARGS --random $RANDOM_N"

SELECTED_IDS=$(python3 "$SCRIPT_DIR/selector.py" $SELECTOR_ARGS)
if [ $? -ne 0 ] || [ -z "$SELECTED_IDS" ]; then
    echo "ERROR: No scenarios selected. Check your filters." >&2
    exit 1
fi

SCENARIO_COUNT=$(echo "$SELECTED_IDS" | wc -l)
echo "Selected $SCENARIO_COUNT scenarios."
echo ""

# ── YAML helpers ──────────────────────────────────────────────────────────────

# Extracts a field from a scenario block. Usage: get_field <scenario_id> <field>
get_field() {
    local id="$1" field="$2"
    python3 -c "
import yaml
with open('$MANIFEST') as f:
    m = yaml.safe_load(f)
for s in m['scenarios']:
    if s['id'] == '$id':
        v = s.get('$field', '')
        if isinstance(v, list):
            print('\n'.join(str(x) for x in v))
        else:
            print(v if v else '')
        break
" 2>/dev/null
}

# Returns all scenario IDs
get_scenario_ids() {
    python3 -c "
import yaml
with open('$MANIFEST') as f:
    m = yaml.safe_load(f)
for s in m['scenarios']:
    print(s['id'])
"
}

# Returns inject commands for adb_inject scenarios
get_inject_cmds() {
    local id="$1"
    python3 -c "
import yaml
with open('$MANIFEST') as f:
    m = yaml.safe_load(f)
for s in m['scenarios']:
    if s['id'] == '$id' and 'inject' in s:
        for inj in s['inject']:
            print(inj.get('adb_cmd', ''))
"
}

get_cleanup_cmds() {
    local id="$1"
    python3 -c "
import yaml
with open('$MANIFEST') as f:
    m = yaml.safe_load(f)
for s in m['scenarios']:
    if s['id'] == '$id' and 'inject' in s:
        for inj in s['inject']:
            c = inj.get('cleanup', '')
            if c:
                print(c)
"
}

get_pkg_name() {
    local apk="$1"
    local pkg=""
    if [ -n "${ANDROID_HOME:-}" ]; then
        local aapt_bin="$ANDROID_HOME/build-tools/$(ls "$ANDROID_HOME/build-tools/" 2>/dev/null | sort -V | tail -1)/aapt2"
        pkg=$("$aapt_bin" dump packagename "$apk" 2>/dev/null || true)
    fi
    [ -z "$pkg" ] && pkg=$(aapt2 dump packagename "$apk" 2>/dev/null || true)
    echo "$pkg"
}

# Install APK as sideloaded (no trusted installer).
# ADB install sets initiatingPackageName=com.android.shell which is treated as
# a trusted OEM installer. Push + pm install -i <real-pkg> uses a non-OEM
# installer so AndroDR correctly marks the app as sideloaded.
sideload_install() {
    local apk="$1"
    local remote="/data/local/tmp/$(basename "$apk")"
    $ADB push "$apk" "$remote" </dev/null >/dev/null 2>&1 || return 1
    $ADB shell pm install -t -i com.androdr.debug "$remote" </dev/null 2>&1 | tail -1 | grep -q "Success"
    local rc=$?
    $ADB shell rm -f "$remote" </dev/null 2>/dev/null
    return $rc
}

# ── Cert-hash IOC seeding (mercenary_cert_hash) ───────────────────────────────
#
# Asks the debug build to store the fixture's signing cert as a feed-like indicator and reload its
# indicator cache: a broadcast to the debug receiver (AdversarySeed.kt), which inserts the row through
# the app's own DAO. Nothing runs on the device but the app, so this works on images without sqlite3
# (the API 36.1 image and the SM-F916B have none; #424), and a schema change is a compile error in the
# app instead of a silent INSERT failure here. The app is not restarted, so the VPN stays on for the
# DNS scenarios. Pinned by test_run_sh_seed.py and AdversarySeedTest.
#
# Returns non-zero, with the reason on stdout, when any step fails, so the caller reports a setup
# failure instead of a scenario that simply never detects anything.
SEED_TIMEOUT=120
# The debug receiver's own lines (AdversarySeed.LOG_SEEDED / LOG_REFUSED). "Seeded" is logged only after
# the row is stored and IndicatorResolver.refreshCache() has returned, so it is proof the scan will see
# the row; another update's cache-refresh line is not (it may have read the table before the seed).
SEED_TAG="ScanBroadcastReceiver"
SEED_DONE_LINE="Seeded cert hash"
SEED_REFUSED_LINE="Seed refused"

seed_log_count() {
    $ADB logcat -d -s "$SEED_TAG:*" </dev/null 2>/dev/null | grep -c "$1" || true
}

seed_cert_hash() {
    local apk="$1" cert_hash done_before refused_before waited
    cert_hash=$(keytool -printcert -jarfile "$apk" 2>/dev/null | grep "SHA256:" | head -1 | awk '{print $2}' | tr -d ':' | tr 'A-F' 'a-f' || true)
    if [ -z "$cert_hash" ]; then
        echo "  could not read the fixture's signing cert (keytool -printcert)"
        return 1
    fi
    done_before=$(seed_log_count "$SEED_DONE_LINE")
    refused_before=$(seed_log_count "$SEED_REFUSED_LINE")
    $ADB shell am broadcast -a com.androdr.ACTION_SEED_CERT --es cert_hash "$cert_hash" -n com.androdr.debug/com.androdr.debug.ScanBroadcastReceiver </dev/null >/dev/null 2>&1
    waited=0
    while [ $waited -lt $SEED_TIMEOUT ]; do
        [ "$(seed_log_count "$SEED_DONE_LINE")" -gt "${done_before:-0}" ] && return 0
        if [ "$(seed_log_count "$SEED_REFUSED_LINE")" -gt "${refused_before:-0}" ]; then
            echo "  the debug app refused the cert hash '$cert_hash' (not a SHA-256 hash)"
            return 1
        fi
        sleep 3; waited=$((waited + 3))
    done
    echo "  cert hash not seeded: no '$SEED_TAG: $SEED_DONE_LINE' line within ${SEED_TIMEOUT}s (is this debug build older than the seed broadcast?)"
    return 1
}

# ── Signed-release scenarios (intel_release) ─────────────────────────────────

intel_stop_server() {
    if [ -n "$INTEL_SERVER_PID" ]; then
        kill "$INTEL_SERVER_PID" 2>/dev/null || true
        wait "$INTEL_SERVER_PID" 2>/dev/null || true
        INTEL_SERVER_PID=""
    fi
}

# Serves directory $1 on 127.0.0.1:$INTEL_PORT, replacing any previous tree.
intel_serve() {
    local dir="$1" waited=0
    intel_stop_server
    python3 -m http.server "$INTEL_PORT" --bind 127.0.0.1 --directory "$dir" >/dev/null 2>&1 &
    INTEL_SERVER_PID=$!
    while [ $waited -lt 10 ]; do
        # Every variant's tree has release.json (the unsigned one lacks only the .sig).
        curl -fs -o /dev/null "http://127.0.0.1:$INTEL_PORT/release.json" && return 0
        sleep 1; waited=$((waited + 1))
    done
    echo "  local rules server did not start on port $INTEL_PORT"
    return 1
}

# Points the debug build back at the real rules repo. Its loaded intel stays as the last scenario
# left it (no remote rules) until its next refresh: run signed-release scenarios last.
intel_reset() {
    intel_stop_server
    # '' : the device shell's empty string (adb joins its arguments into one command line).
    $ADB shell setprop "$INTEL_PROP" "''" </dev/null 2>/dev/null || true
    $ADB reverse --remove "tcp:$INTEL_PORT" </dev/null 2>/dev/null || true
}

# One IntelRefresher run in a fresh app process (the release verifier and ioc-data manifest cache a
# verified release for 10 minutes, so the previous tree must not survive), with its status copied
# to $1. The receiver writes the status file last, so its presence means the refresh finished.
intel_refresh() {
    local out="$1" remote="/sdcard/Android/data/com.androdr.debug/files/$INTEL_FILE" waited=0
    $ADB shell rm -f "$remote" </dev/null 2>/dev/null || true
    $ADB shell am force-stop com.androdr.debug </dev/null 2>/dev/null || true
    # The receiver releases this broadcast before the refresh (a slow phone's refresh outlasts the
    # 60 s broadcast limit), so the app must be in the foreground to keep running until it finishes.
    $ADB shell am start -W -n com.androdr.debug/com.androdr.MainActivity </dev/null >/dev/null 2>&1 || true
    # 0x20 = FLAG_INCLUDE_STOPPED_PACKAGES: a force-stopped app gets no broadcast without it.
    $ADB shell am broadcast -f 0x20 -a "$INTEL_ACTION" -n com.androdr.debug/com.androdr.debug.ScanBroadcastReceiver </dev/null >/dev/null 2>&1
    while [ $waited -lt $INTEL_REFRESH_TIMEOUT ]; do
        if $ADB shell "[ -f $remote ]" </dev/null 2>/dev/null; then
            $ADB pull "$remote" "$out" </dev/null >/dev/null 2>&1 && return 0
        fi
        sleep 3; waited=$((waited + 3))
    done
    echo "  no intel refresh status within ${INTEL_REFRESH_TIMEOUT}s (is this debug build older than $INTEL_ACTION?)"
    return 1
}

# Loads the pinned release first (so the critical feeds have a fresh success, as on a phone that
# is up to date, and each scenario's refusal is the first failure after it), then the scenario's release. Leaves the app running with the scenario's refresh done and
# its status in $WORKDIR/intel-<id>.txt. Returns non-zero, with the reason on stdout, on any setup failure.
intel_release_setup() {
    local id="$1" variant="$2" base="$WORKDIR/intel-tree-baseline" tree="$WORKDIR/intel-tree-$id"
    if [ ! -f "$RULES_ROOT/release.json" ]; then
        echo "  $RULES_ROOT has no release.json: run git submodule update --init"
        return 1
    fi
    python3 "$SCRIPT_DIR/intel-release.py" baseline "$RULES_ROOT" "$base" || return 1
    python3 "$SCRIPT_DIR/intel-release.py" "$variant" "$RULES_ROOT" "$tree" || return 1
    INTEL_USED=true
    $ADB reverse "tcp:$INTEL_PORT" "tcp:$INTEL_PORT" </dev/null >/dev/null 2>&1 || { echo "  adb reverse failed"; return 1; }
    $ADB shell setprop "$INTEL_PROP" "http://127.0.0.1:$INTEL_PORT/" </dev/null || { echo "  setprop $INTEL_PROP failed"; return 1; }
    intel_serve "$base" || return 1
    echo "  Loading the pinned release (baseline)..."
    intel_refresh "$WORKDIR/intel-baseline-$id.txt" || return 1
    if ! grep -qx "feed_health sigma_rules: last_error=none" "$WORKDIR/intel-baseline-$id.txt" \
        || ! grep -qx "feed_health public_repo_ioc: last_error=none" "$WORKDIR/intel-baseline-$id.txt" \
        || grep -qx "intel refresh: sigma_remote_rules=0" "$WORKDIR/intel-baseline-$id.txt"; then
        echo "  the pinned release did not load from the local server:"
        sed 's/^/    /' "$WORKDIR/intel-baseline-$id.txt"
        return 1
    fi
    intel_serve "$tree" || return 1
    echo "  Serving the $variant release..."
    intel_refresh "$WORKDIR/intel-$id.txt" || return 1
}

# ── Per-scenario execution ────────────────────────────────────────────────────

run_scenario() {
    local id="$1"
    local source track sha256 fixture roadmap_issue pkg_name apk_path

    source=$(get_field "$id" "source")
    track=$(get_field "$id" "track")
    roadmap_issue=$(get_field "$id" "roadmap_issue")
    sha256=$(get_field "$id" "sha256")
    fixture=$(get_field "$id" "fixture")

    echo "──────────────────────────────────────────────────────────"
    echo "  Scenario: $id  (Track $track, source=$source)"
    echo "──────────────────────────────────────────────────────────"

    apk_path=""

    # Step 1: DOWNLOAD / LOCATE APK
    case "$source" in
        malwarebazaar)
            if [ -z "${MALWAREBAZAAR_API_KEY:-}" ]; then
                echo "  SKIPPED — MALWAREBAZAAR_API_KEY not set"
                RESULTS[$id]="SKIPPED"
                return
            fi
            if [ "$sha256" = "<pin>" ] || [ -z "$sha256" ]; then
                echo "  SKIPPED — SHA256 not pinned in manifest"
                RESULTS[$id]="SKIPPED"
                return
            fi
            echo "  Downloading from MalwareBazaar..."
            curl -s -X POST https://mb-api.abuse.ch/api/v1/ \
                -d "query=get_file&sha256_hash=$sha256" \
                -H "Auth-Key: $MALWAREBAZAAR_API_KEY" \
                -o "$WORKDIR/sample.zip"
            cd "$WORKDIR"
            7z x -pinfected -aoa -o"$WORKDIR" sample.zip >/dev/null 2>&1 || true
            # MalwareBazaar zips contain the file named <sha256>.apk
            apk_path="$WORKDIR/${sha256}.apk"
            if [ ! -f "$apk_path" ]; then
                apk_path="$WORKDIR/$sha256"
            fi
            if [ ! -f "$apk_path" ]; then
                apk_path=$(find "$WORKDIR" -name "*.apk" | head -1 || true)
            fi
            if [ ! -f "$apk_path" ]; then
                echo "  FAIL — could not extract sample from ZIP"
                RESULTS[$id]="FAIL"
                return
            fi
            # Verify hash
            actual_hash=$(sha256sum "$apk_path" | awk '{print $1}')
            if [ "$actual_hash" != "$sha256" ]; then
                echo "  FAIL — SHA256 mismatch: expected $sha256, got $actual_hash"
                RESULTS[$id]="FAIL"
                return
            fi
            ;;
        fixture)
            apk_path="$SCRIPT_DIR/$fixture"
            if [ ! -f "$apk_path" ]; then
                echo "  FAIL — fixture APK not found: $apk_path"
                echo "  Run: cd test-adversary/fixtures/mercenary && ./build-fixtures.sh"
                RESULTS[$id]="FAIL"
                return
            fi
            ;;
        adb_inject)
            # No APK to install
            ;;
        intel_release)
            # Nothing installed: a release served from this host (intel_release_setup, below).
            ;;
        baseline)
            # Nothing installed, nothing injected — the device as-is. Asserts what
            # the report says when there is no threat, which every other scenario
            # by construction cannot (#332).
            ;;
        *)
            echo "  FAIL — unknown source: $source"
            RESULTS[$id]="FAIL"
            return
            ;;
    esac

    # Step 2: NETWORK CUT (optional — malware APKs are installed but never executed)
    if ! $SKIP_ISOLATION; then
        $ADB shell svc wifi disable 2>/dev/null || true
        $ADB shell svc data disable 2>/dev/null || true
        echo "  Network isolated"
    fi

    # Step 3: INSTALL (as sideloaded — no trusted installer)
    if [ -n "$apk_path" ]; then
        echo "  Installing $apk_path..."
        if sideload_install "$apk_path"; then
            pkg_name=$(get_pkg_name "$apk_path")
            if [ -n "$pkg_name" ]; then
                INSTALLED_PACKAGES+=("$pkg_name")
            fi
            echo "  Installed: $pkg_name"
        else
            echo "  WARNING: install may have failed"
        fi
    fi

    # Step 4: INJECT (adb_inject scenarios)
    if [ "$source" = "adb_inject" ]; then
        INJECTED_SCENARIOS+=("$id")
        while IFS= read -r cmd; do
            [ -z "$cmd" ] && continue
            echo "  Injecting: adb $cmd"
            $ADB $cmd 2>/dev/null || true
        done < <(get_inject_cmds "$id")
        # The scan reads DNS from the stored log at its start, and DnsLogBuffer flushes every 2 s:
        # wait past one flush so an injected query is in the scan's own dns_monitor records.
        sleep "$DNS_FLUSH_WAIT_S"
    fi

    # Step 5: SEED IOC DB (cert-hash scenario only). A failed seed is a setup
    # failure: without the row the scenario cannot detect anything.
    if [ "$id" = "mercenary_cert_hash" ] && [ -n "$apk_path" ]; then
        echo "  Seeding cert hash into IOC DB..."
        if ! seed_cert_hash "$apk_path"; then
            echo "  FAIL — setup: cert hash IOC could not be seeded"
            RESULTS[$id]="FAIL"
            if [ -n "${pkg_name:-}" ]; then
                $ADB uninstall "$pkg_name" >/dev/null 2>&1 || true
            fi
            if ! $SKIP_ISOLATION; then
                $ADB shell svc wifi enable 2>/dev/null || true
                $ADB shell svc data enable 2>/dev/null || true
            fi
            return
        fi
    fi

    # Step 5b: SERVE A SIGNED-RELEASE VARIANT (intel_release scenarios only).
    if [ "$source" = "intel_release" ]; then
        echo "  Setting up release variant '$(get_field "$id" "release")'..."
        if ! intel_release_setup "$id" "$(get_field "$id" "release")"; then
            echo "  FAIL — setup: the release variant could not be served and loaded"
            RESULTS[$id]="FAIL"
            intel_reset
            return
        fi
    fi

    # Step 6: TRIGGER SCAN
    echo "  Triggering scan..."
    # Delete the previous report first; otherwise the poll loop below sees a
    # stale file from the initial threat-DB update or a prior scenario and pulls
    # the wrong scan output. Load mode does the same on its single-scan path.
    $ADB shell rm -f /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt 2>/dev/null || true
    $ADB shell am broadcast -a com.androdr.ACTION_SCAN -n com.androdr.debug/com.androdr.debug.ScanBroadcastReceiver </dev/null >/dev/null 2>&1
    # Poll for report file instead of fixed sleep
    local waited=0
    while [ $waited -lt 60 ]; do
        if $ADB shell "[ -f /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt ]" 2>/dev/null; then
            sleep 2; break  # small grace period after file appears
        fi
        sleep 2; waited=$((waited + 2))
    done

    # Step 6: PULL REPORT
    local report="$WORKDIR/androdr-${id}.txt"
    $ADB pull /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt "$report" 2>/dev/null || true
    # The report shows neither feed health nor the remote rule count: assert on the refresh's status too.
    if [ "$source" = "intel_release" ] && [ -f "$report" ]; then
        { echo ""; echo "== INTEL REFRESH STATUS (debug harness) =="; cat "$WORKDIR/intel-$id.txt"; } >> "$report"
    fi

    # Step 7: NETWORK RESTORE
    if ! $SKIP_ISOLATION; then
        $ADB shell svc wifi enable 2>/dev/null || true
        $ADB shell svc data enable 2>/dev/null || true
        echo "  Network restored"
    fi

    # Step 8: UI REVIEW
    if ! $NO_PAUSE; then
        echo ""
        echo "  >>> Review AndroDR UI on the emulator. Press ENTER to continue."
        read -r _
    fi

    # Step 9: DIFF
    local patterns_file="$EXPECTED_DIR/${id}.patterns"
    local fail=false
    # Assertions live in check-patterns.sh so they are unit-testable without a
    # device (test_check_patterns.py) — a `!`-prefixed line asserts absence.
    if ! bash "$SCRIPT_DIR/check-patterns.sh" "$report" "$patterns_file"; then
        fail=true
    fi

    # Step 10: RESULT
    if $fail; then
        if [ -n "$roadmap_issue" ] && [ "$roadmap_issue" != "None" ] && [ "$roadmap_issue" != "" ]; then
            echo "  → EXPECTED FAIL (roadmap #$roadmap_issue)"
            RESULTS[$id]="EXPECTED FAIL (#$roadmap_issue)"
        else
            echo "  → FAIL"
            RESULTS[$id]="FAIL"
        fi
    else
        echo "  → PASS"
        RESULTS[$id]="PASS"
    fi

    # Step 11: CLEANUP
    if [ "$source" = "intel_release" ]; then
        intel_reset
    fi
    if [ "$source" = "adb_inject" ]; then
        while IFS= read -r cmd; do
            [ -z "$cmd" ] && continue
            $ADB $cmd 2>/dev/null || true
        done < <(get_cleanup_cmds "$id")
    fi
    if [ -n "${pkg_name:-}" ]; then
        $ADB uninstall "$pkg_name" >/dev/null 2>&1 || true
        # Remove from tracked array (safe for empty arrays)
        local new_arr=()
        for p in "${INSTALLED_PACKAGES[@]+"${INSTALLED_PACKAGES[@]}"}"; do
            [ "$p" != "$pkg_name" ] && new_arr+=("$p")
        done
        INSTALLED_PACKAGES=("${new_arr[@]+"${new_arr[@]}"}")
    fi
    echo ""
}

STATE_FILE="/tmp/androdr-loaded-packages.txt"

if [ "$MODE" = "load" ] || [ "$MODE" = "guided" ]; then
    # ── Batch install all selected scenarios ─────────────────────────────
    > "$STATE_FILE"
    SETUP_FAILED=()

    # Save stdin fd, redirect to /dev/null for install phase (ADB/keytool consume stdin)
    exec 3<&0 0</dev/null

    for scenario_id in $SELECTED_IDS; do
        source=$(get_field "$scenario_id" "source")
        sha256=$(get_field "$scenario_id" "sha256")
        fixture=$(get_field "$scenario_id" "fixture")
        apk_path=""

        case "$source" in
            malwarebazaar)
                if [ -z "${MALWAREBAZAAR_API_KEY:-}" ]; then
                    echo "  SKIP $scenario_id — no API key"; continue
                fi
                if [ "$sha256" = "<pin>" ] || [ -z "$sha256" ]; then
                    echo "  SKIP $scenario_id — SHA256 not pinned"; continue
                fi
                echo "  Downloading $scenario_id..."
                curl -s -X POST https://mb-api.abuse.ch/api/v1/ \
                    -d "query=get_file&sha256_hash=$sha256" \
                    -H "Auth-Key: $MALWAREBAZAAR_API_KEY" \
                    -o "$WORKDIR/sample-${scenario_id}.zip"
                cd "$WORKDIR"
                7z x -pinfected -aoa -o"$WORKDIR" "sample-${scenario_id}.zip" >/dev/null 2>&1 || true
                apk_path="$WORKDIR/${sha256}.apk"
                [ -f "$apk_path" ] || apk_path="$WORKDIR/$sha256"
                [ -f "$apk_path" ] || apk_path=$(find "$WORKDIR" -name "*.apk" -newer "$WORKDIR/sample-${scenario_id}.zip" 2>/dev/null | head -1 || true)
                [ -f "$apk_path" ] || { echo "  FAIL $scenario_id — could not extract"; continue; }
                ;;
            fixture)
                apk_path="$SCRIPT_DIR/$fixture"
                [ -f "$apk_path" ] || { echo "  FAIL $scenario_id — fixture not found: $apk_path"; continue; }
                ;;
            adb_inject) ;;
            intel_release)
                echo "  SKIP $scenario_id — signed-release scenarios run one at a time: use regression mode (--only $scenario_id)"
                continue ;;
            *) continue ;;
        esac

        if [ -n "$apk_path" ]; then
            echo "  Installing $scenario_id..."
            if sideload_install "$apk_path"; then
                local_pkg=$(get_pkg_name "$apk_path")
                [ -n "$local_pkg" ] && echo "$local_pkg" >> "$STATE_FILE"
                INSTALLED_PACKAGES+=("${local_pkg:-unknown}")
                echo "  Installed: $local_pkg"
            else
                echo "  WARNING: $scenario_id install may have failed"
            fi
        fi

        if [ "$source" = "adb_inject" ]; then
            INJECTED_SCENARIOS+=("$scenario_id")
            while IFS= read -r cmd; do
                [ -z "$cmd" ] && continue
                echo "  Injecting ($scenario_id): adb $cmd"
                $ADB $cmd </dev/null 2>/dev/null || true
            done < <(get_inject_cmds "$scenario_id")
        fi

        if [ "$scenario_id" = "mercenary_cert_hash" ] && [ -n "$apk_path" ]; then
            echo "  Seeding cert hash..."
            if ! seed_cert_hash "$apk_path"; then
                echo "  FAIL $scenario_id — setup: cert hash IOC could not be seeded"
                SETUP_FAILED+=("$scenario_id")
            fi
        fi
    done

    # Restore stdin for interactive prompts
    exec 0<&3 3<&-

    # Same flush wait as the per-scenario path, once for every injection above.
    sleep "$DNS_FLUSH_WAIT_S"

    echo ""
    echo "  Triggering scan..."
    # Delete old report so we can detect the new one
    $ADB shell rm /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt 2>/dev/null || true
    $ADB shell am broadcast -a com.androdr.ACTION_SCAN -n com.androdr.debug/com.androdr.debug.ScanBroadcastReceiver </dev/null >/dev/null 2>&1
    # Poll for report file instead of fixed sleep
    scan_waited=0
    while [ $scan_waited -lt 90 ]; do
        if $ADB shell "[ -f /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt ]" 2>/dev/null; then
            sleep 2; break
        fi
        sleep 2; scan_waited=$((scan_waited + 2))
    done

    REPORT="$WORKDIR/androdr-loaded.txt"
    $ADB pull /sdcard/Android/data/com.androdr.debug/files/androdr_last_report.txt "$REPORT" 2>/dev/null || true

    installed_count=$(wc -l < "$STATE_FILE" 2>/dev/null || echo 0)

    echo ""
    echo "============================================================"
    echo "  AndroDR loaded with $installed_count samples."
    if [ ${#SETUP_FAILED[@]} -gt 0 ]; then
        echo "  SETUP FAILED (do not trust these scenarios' results): ${SETUP_FAILED[*]}"
    fi
    echo "  Open the app on the emulator to explore."
    echo ""
    if [ "$MODE" = "load" ]; then
        if $NO_PAUSE; then
            echo "  Run ./test-adversary/cleanup.sh $SERIAL when done."
            echo "============================================================"
        else
            echo "  Press ENTER when done to clean up."
            echo "  (If interrupted: ./test-adversary/cleanup.sh $SERIAL)"
            echo "============================================================"
            read -r _
        fi
        exit 0
    fi

    # ── Guided mode: category walkthrough ────────────────────────────────
    echo "  Guided walkthrough starting. Press ENTER after each category."
    echo "  (If interrupted: ./test-adversary/cleanup.sh $SERIAL)"
    echo "============================================================"
    echo ""

    GUIDED_PASS=0
    GUIDED_FAIL=0
    GUIDED_EXPECTED=0

    # Category 1: Device Posture (always shown)
    echo "═══════════════════════════════════════════════════"
    echo "  CATEGORY 1: Device Posture"
    echo "═══════════════════════════════════════════════════"
    echo "  Check the Device tab in AndroDR."
    echo ""
    echo "  Report assertions:"
    for pattern in "USB Debugging" "Screen Lock" "CVEs"; do
        if grep -qF "$pattern" "$REPORT" 2>/dev/null; then
            echo "  ✓ \"$pattern\" found"
            ((GUIDED_PASS++)) || true
        else
            echo "  ✗ \"$pattern\" not found"
            ((GUIDED_FAIL++)) || true
        fi
    done
    echo ""
    echo "  Press ENTER to continue..."
    read -r _

    # Remaining categories by track
    declare -A TRACK_CATS
    TRACK_CATS[1]="Commodity Malware"
    TRACK_CATS[2]="Stalkerware"
    TRACK_CATS[3]="Mercenary Simulation"
    TRACK_CATS[4]="CVE Detection"
    TRACK_CATS[5]="Benign Baseline"

    cat_num=2
    for track_num in 1 2 3 4 5; do
        cat_name="${TRACK_CATS[$track_num]}"
        has_scenarios=false

        for scenario_id in $SELECTED_IDS; do
            t=$(get_field "$scenario_id" "track")
            [ "$t" = "$track_num" ] && has_scenarios=true && break
        done
        $has_scenarios || continue

        echo ""
        echo "═══════════════════════════════════════════════════"
        echo "  CATEGORY $cat_num: $cat_name"
        echo "═══════════════════════════════════════════════════"
        echo ""

        for scenario_id in $SELECTED_IDS; do
            t=$(get_field "$scenario_id" "track")
            [ "$t" = "$track_num" ] || continue

            roadmap=$(get_field "$scenario_id" "roadmap_issue")
            patterns_file="$EXPECTED_DIR/${scenario_id}.patterns"
            [ -f "$patterns_file" ] || continue

            echo "  Scenario: $scenario_id"
            while IFS= read -r pattern || [ -n "$pattern" ]; do
                pattern="${pattern%$'\r'}"
                [ -z "$pattern" ] && continue
                case "$pattern" in '#'*) continue ;; esac
                # One assertion through guided-check.sh: the same sigils as check-patterns.sh,
                # and a MALFORMED pattern always counts as a failure (never an expected fail).
                # `|| check_status=$?`: under `set -e` a miss (1) or an expected fail (2) run as a plain
                # command would end the walkthrough before it is counted (test_run_sh_guided.py).
                check_status=0
                bash "$SCRIPT_DIR/guided-check.sh" "$REPORT" "$pattern" "$roadmap" </dev/null || check_status=$?
                case "$check_status" in
                    0) ((GUIDED_PASS++)) || true ;;
                    2) ((GUIDED_EXPECTED++)) || true ;;
                    *) ((GUIDED_FAIL++)) || true ;;
                esac
            done < "$patterns_file"
        done

        echo ""
        echo "  Press ENTER to continue..."
        read -r _
        ((cat_num++)) || true
    done

    echo ""
    echo "═══════════════════════════════════════════════════"
    echo "  GUIDED SUMMARY"
    echo "═══════════════════════════════════════════════════"
    echo "  Assertions: $GUIDED_PASS passed, $GUIDED_FAIL failed, $GUIDED_EXPECTED expected fail"
    echo ""
    echo "  Press ENTER to clean up."
    read -r _
    exit 0
fi

# ── Main loop ─────────────────────────────────────────────────────────────────

# ── Regression mode ──────────────────────────────────────────────────────────
for scenario_id in $SELECTED_IDS; do
    run_scenario "$scenario_id" || true
done

# ── Summary ───────────────────────────────────────────────────────────────────

echo "============================================================"
echo "  SUMMARY"
echo "============================================================"
printf "  %-30s  %s\n" "SCENARIO" "RESULT"
printf "  %-30s  %s\n" "--------" "------"
FAIL_COUNT=0
for id in $SELECTED_IDS; do
    result="${RESULTS[$id]:-NOT RUN}"
    printf "  %-30s  %s\n" "$id" "$result"
    [ "$result" = "FAIL" ] && ((FAIL_COUNT++)) || true
done
echo "============================================================"
if [ "$FAIL_COUNT" -gt 0 ]; then
    echo "  $FAIL_COUNT scenario(s) FAILED"
    exit 1
fi

pass=$(echo "${RESULTS[@]}" | tr ' ' '\n' | grep -c "^PASS$" || true)
fail=$(echo "${RESULTS[@]}" | tr ' ' '\n' | grep -c "^FAIL$" || true)
expected=$(echo "${RESULTS[@]}" | tr ' ' '\n' | grep -c "^EXPECTED" || true)
skip=$(echo "${RESULTS[@]}" | tr ' ' '\n' | grep -c "^SKIP" || true)
echo "  PASS: $pass  FAIL: $fail  EXPECTED FAIL: $expected  SKIPPED: $skip"
echo "============================================================"
