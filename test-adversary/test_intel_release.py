"""Pins the signed-release scenarios (#238) to the app code they exercise.

intel-release.py builds the rules-repo tree a debug build is served (run.sh, source: intel_release),
each variant changing the pinned release in exactly one way. These tests check each variant's one
change on a synthetic tree (no submodule needed, so they run in the python-pipeline CI job), that
each scenario's .patterns asserts the reason the app's code gives that change (and that androdr-114
does not fire on a first occurrence: androdr-114 needs a 1 h re-observed run), and that run.sh, the debug receiver and the debug
override agree on their names. The rollback fixture's signature and version are pinned on the
Kotlin side (AdversaryRollbackFixtureTest), where the app's own verifier and floor are.
"""

import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).parent
REPO = HERE.parent
RUN_SH = HERE / "run.sh"
MANIFEST = HERE / "manifest.yml"
EXPECTED = HERE / "fixtures" / "expected"
ROLLBACK = HERE / "fixtures" / "intel" / "rollback"
DEBUG = REPO / "app" / "src" / "debug"
RECEIVER_KT = DEBUG / "java" / "com" / "androdr" / "debug" / "ScanBroadcastReceiver.kt"
INTEL_KT = DEBUG / "java" / "com" / "androdr" / "debug" / "AdversaryIntel.kt"
OVERRIDE_KT = DEBUG / "java" / "com" / "androdr" / "ioc" / "RulesRepoOverride.kt"
DEBUG_MANIFEST = DEBUG / "AndroidManifest.xml"
VERIFIER_KT = REPO / "app" / "src" / "main" / "java" / "com" / "androdr" / "integrity" / "SignedReleaseVerifier.kt"
RULE_114 = REPO / "app" / "src" / "main" / "res" / "raw" / "sigma_androdr_114_intel_integrity.yml"
CI_YML = REPO / ".github" / "workflows" / "ci.yml"

spec = importlib.util.spec_from_file_location("intel_release", HERE / "intel-release.py")
intel_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intel_release)

# What the app's code makes of each variant (SignedReleaseVerifier.fetchAndVerify, checkManifest).
EXPECTED_REASON = {
    "unsigned": "release_unreachable",
    "tampered": "signature_invalid",
    "rollback": "rollback_refused",
    "mismatch": "release_mismatch",
}
FINDING_LINE = r"\[!!\] .*Threat intelligence could not be verified"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def rules_root(tmp_path):
    """A consistent pinned tree: release.json names the two manifests' real hashes."""
    root = tmp_path / "rules"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / "rules").mkdir()
    (root / "rules" / "a.yml").write_text("id: a\n")
    (root / "rules.txt").write_text("rules/a.yml\n")
    rules_manifest = sha(b"id: a\n").encode() + b"  rules/a.yml\n"
    ioc_manifest = b"0" * 64 + b"  ioc-data/x.yml\n"
    (root / "rules.sha256").write_bytes(rules_manifest)
    (root / "ioc-data.sha256").write_bytes(ioc_manifest)
    index = {
        "format": 1,
        "version": 1796229018,
        "manifests": {"rules.sha256": sha(rules_manifest), "ioc-data.sha256": sha(ioc_manifest)},
    }
    (root / "release.json").write_text(json.dumps(index, indent=2) + "\n")
    (root / "release.json.sig").write_text("-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n")
    return root


def built(variant, rules_root, tmp_path):
    out = tmp_path / f"out-{variant}"
    intel_release.build(variant, rules_root, out)
    return out


def files(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_baseline_is_the_pinned_tree_without_git(rules_root, tmp_path):
    out = built("baseline", rules_root, tmp_path)
    expected = {k: v for k, v in files(rules_root).items() if not k.startswith(".git/")}
    assert files(out) == expected


def test_unsigned_lacks_only_the_signature(rules_root, tmp_path):
    base, out = files(built("baseline", rules_root, tmp_path)), files(built("unsigned", rules_root, tmp_path))
    assert "release.json.sig" not in out
    assert out == {k: v for k, v in base.items() if k != "release.json.sig"}


def test_tampered_changes_exactly_one_byte_of_a_still_valid_index(rules_root, tmp_path):
    base, out = files(built("baseline", rules_root, tmp_path)), files(built("tampered", rules_root, tmp_path))
    before, after = base["release.json"], out["release.json"]
    assert len(before) == len(after)
    assert sum(a != b for a, b in zip(before, after)) == 1
    parsed_before, parsed_after = json.loads(before), json.loads(after)
    assert parsed_after["version"] != parsed_before["version"]
    assert parsed_after["manifests"] == parsed_before["manifests"]
    assert {k: v for k, v in out.items() if k != "release.json"} == {
        k: v for k, v in base.items() if k != "release.json"
    }


@pytest.mark.parametrize("version", [1796229018, 1796229019, 10, 9])
def test_tamper_flips_the_last_version_digit(version):
    index = f'{{"format": 1, "version": {version}, "manifests": {{}}}}'.encode()
    out = intel_release.tamper(index)
    assert json.loads(out)["version"] == version - version % 10 + (version % 10 + 1) % 10


def test_rollback_serves_the_first_signed_release(rules_root, tmp_path):
    out = files(built("rollback", rules_root, tmp_path))
    assert out["release.json"] == (ROLLBACK / "release.json").read_bytes()
    assert out["release.json.sig"] == (ROLLBACK / "release.json.sig").read_bytes()
    assert json.loads(out["release.json"])["version"] == 1796223551


def test_mismatch_changes_only_the_rules_manifest_away_from_its_signed_hash(rules_root, tmp_path):
    base, out = files(built("baseline", rules_root, tmp_path)), files(built("mismatch", rules_root, tmp_path))
    signed = json.loads(out["release.json"])["manifests"]
    assert sha(base["rules.sha256"]) == signed["rules.sha256"]
    assert sha(out["rules.sha256"]) != signed["rules.sha256"]
    assert sha(out["ioc-data.sha256"]) == signed["ioc-data.sha256"]
    assert {k: v for k, v in out.items() if k != "rules.sha256"} == {
        k: v for k, v in base.items() if k != "rules.sha256"
    }


def test_unknown_variant_and_missing_tree_are_refused(rules_root, tmp_path):
    with pytest.raises(ValueError):
        intel_release.build("forged", rules_root, tmp_path / "o")
    with pytest.raises(FileNotFoundError):
        intel_release.build("baseline", tmp_path / "nowhere", tmp_path / "o")
    cli = subprocess.run(
        ["python3", str(HERE / "intel-release.py"), "forged", str(rules_root), str(tmp_path / "o")],
        capture_output=True, text=True,
    )
    assert cli.returncode == 1 and "unknown variant" in cli.stderr


def intel_scenarios():
    import yaml
    scenarios = yaml.safe_load(MANIFEST.read_text())["scenarios"]
    return [s for s in scenarios if s.get("source") == "intel_release"]


def test_every_variant_has_exactly_one_scenario():
    assert sorted(s["release"] for s in intel_scenarios()) == sorted(EXPECTED_REASON)


def integrity_codes():
    return set(re.findall(r'^\s+[A-Z_]+\("([a-z_]+)"\)', VERIFIER_KT.read_text(), re.MULTILINE))


@pytest.mark.parametrize("scenario", intel_scenarios(), ids=lambda s: s["id"])
def test_patterns_assert_the_apps_reason_and_finding(scenario):
    reason = EXPECTED_REASON[scenario["release"]]
    assert reason in integrity_codes(), f"{reason} is not an IntegrityReason code"
    lines = (EXPECTED / f"{scenario['id']}.patterns").read_text().splitlines()
    assert f"feed_health sigma_rules: last_error={reason}" in lines
    assert "intel refresh: sigma_remote_rules=0" in lines, "fail closed: no remote rules from this refresh"
    ioc = "none" if scenario["release"] == "mismatch" else reason
    assert f"feed_health public_repo_ioc: last_error={ioc}" in lines
    # Each scenario is a first occurrence: fail closed, but no androdr-114 for any reason
    # (androdr-114's 1 h integrity threshold; per-file CDN skew can briefly produce every one of them).
    assert f"!~{FINDING_LINE}" in lines
    assert f"~{FINDING_LINE}" not in lines
    for p in scenario["expected_patterns"]:
        assert p in lines, f"manifest pattern {p!r} missing from the .patterns file"


def test_finding_pattern_is_rule_114s_triggered_title():
    import yaml
    rule = yaml.safe_load(RULE_114.read_text())
    assert rule["id"] == "androdr-114"
    title = rule["display"]["triggered_title"]
    assert re.fullmatch(r"[A-Za-z ]+", title), "the pattern embeds the title as a literal regex"
    assert FINDING_LINE.endswith(title)
    assert "safe_title" not in rule["display"]


def test_patterns_match_a_report_shaped_like_the_apps(tmp_path):
    """The [!!] line is what ReportFormatter.appendFinding prints for a triggered finding."""
    report = tmp_path / "r.txt"
    status = (
        "\n== INTEL REFRESH STATUS (debug harness) ==\nintel refresh: sigma_remote_rules=0\n"
        "feed_health public_repo_ioc: last_error=signature_invalid\n"
        "feed_health sigma_rules: last_error=signature_invalid\n"
    )
    patterns = str(EXPECTED / "intel_release_tampered.patterns")
    report.write_text(
        "SUMMARY:\n  [OK]  Threat intelligence could not be verified\n" + status
    )
    ok = subprocess.run(["bash", str(HERE / "check-patterns.sh"), str(report), patterns],
                        capture_output=True, text=True)
    assert ok.returncode == 0, "an untriggered [OK] line is not the finding"
    report.write_text(
        "SUMMARY:\n  [!!]  MEDIUM    Threat intelligence could not be verified  (T1554)\n" + status
    )
    fired = subprocess.run(["bash", str(HERE / "check-patterns.sh"), str(report), patterns],
                           capture_output=True, text=True)
    assert fired.returncode == 1, "androdr-114 firing on a first occurrence must fail the scenario"


def test_integrity_threshold_is_the_one_the_patterns_name():
    """The 1 h policy lives in androdr-114 (the app emits durations), and the patterns cite it."""
    import yaml
    threshold = "intel_integrity_failure_ms|gte: 3600000"
    detection = yaml.safe_load(RULE_114.read_text())["detection"]
    assert detection["integrity_failure"] == {"intel_integrity_failure_ms|gte": 3600000}
    for name in ("tampered", "rollback", "mismatch"):
        assert f"androdr-114 {threshold}" in (EXPECTED / f"intel_release_{name}.patterns").read_text()


def kotlin_const(path, name):
    m = re.search(rf'const val {name} = "([^"]+)"', path.read_text())
    assert m, f"{name} not found in {path.name}"
    return m.group(1)


def shell_var(name):
    m = re.search(rf'^{name}="?([^"\n]*)"?$', RUN_SH.read_text(), re.MULTILINE)
    assert m, f"{name} not set in run.sh"
    return m.group(1)


def test_run_sh_and_the_debug_build_agree_on_names():
    action = kotlin_const(INTEL_KT, "ACTION_REFRESH_INTEL")
    assert shell_var("INTEL_ACTION") == action
    assert f'android:name="{action}"' in DEBUG_MANIFEST.read_text()
    assert "AdversaryIntel.ACTION_REFRESH_INTEL" in RECEIVER_KT.read_text()
    assert shell_var("INTEL_FILE") == kotlin_const(INTEL_KT, "FILE_NAME")
    assert shell_var("INTEL_PROP") == kotlin_const(OVERRIDE_KT, "PROPERTY")
    cleanup = (HERE / "cleanup.sh").read_text()
    assert f'setprop {shell_var("INTEL_PROP")} ' in cleanup, "cleanup.sh must clear the override"
    assert f'reverse --remove tcp:{shell_var("INTEL_PORT")}' in cleanup


def test_status_lines_written_by_the_receiver_are_the_ones_asserted():
    src = INTEL_KT.read_text()
    assert '"intel refresh: sigma_remote_rules=$sigmaRemoteRules"' in src
    assert '"feed_health $id: last_error=$error"' in src
    assert '"none"' in src


def test_status_file_is_written_only_after_the_refresh():
    src = RECEIVER_KT.read_text()
    body = src[src.index("private suspend fun refreshIntel("):]
    body = body[: body.index("\n    }\n")]
    assert body.index("intelRefresher.refreshAll()") < body.index("out.writeText(")


def test_ci_path_filter_covers_every_input():
    import yaml
    jobs = yaml.safe_load(CI_YML.read_text())["jobs"]
    python = yaml.safe_load(jobs["changes"]["steps"][1]["with"]["filters"])["python"]
    for path in (
        "test-adversary/**",
        "app/src/debug/**",
        "app/src/main/java/com/androdr/integrity/SignedReleaseVerifier.kt",
        "app/src/main/java/com/androdr/integrity/IntegrityStatus.kt",
        "app/src/main/res/raw/sigma_androdr_114_intel_integrity.yml",
    ):
        assert path in python, f"{path} missing from the python path filter"


def test_readme_requires_the_intel_profile_in_every_release_battery():
    """--load skips the intel_release scenarios, so the battery must run them explicitly."""
    readme = (HERE / "README.md").read_text()
    assert "./test-adversary/run.sh --no-pause --profile intel_integrity" in readme
    assert "**Release battery (required from v1.0).**" in readme
