"""Scanner core: category/scanner resolution, report aggregation, host pools,
parallel execution, and the clamd backend's verdict translation."""

import io
from unittest import mock

import clamd
import pytest

import scanner as scanner_mod
import scanners.clamav as clamav_mod
from scanner import (
    ScannerError,
    ScannerResult,
    ScanReport,
    Verdict,
    category_map,
    resolve_scanners,
    run_scanners,
    time_budget_warnings,
    validate_registry,
)
from scanners.clamav import (
    ClamavScanner,
    DatabaseInfo,
    parse_database_info,
    parse_hosts,
)
from scanners.exav import ExavScanner


def _malware(scanner, kind, reason=None, **kw):
    """ScannerResult in the malware category (the default axis in tests)."""
    return ScannerResult(scanner, "malware", kind, reason, **kw)


def _kind(report, category="malware"):
    """The verdict word for a category — the whole of what the report asserts
    about that axis."""
    return report.verdicts()[category].kind


def test_parse_database_info():
    # 2019-05-31T07:57:34Z
    info = parse_database_info("ClamAV 0.100.2/12321/Fri May 31 07:57:34 2019\n")
    assert info == DatabaseInfo(12321, 1559289454.0)
    # ctime pads a one-digit day with a space.
    info = parse_database_info("ClamAV 1.4.3/27000/Mon Nov  3 08:00:00 2025")
    assert info == DatabaseInfo(27000, 1762156800.0)


def test_parse_database_info_without_a_database():
    assert parse_database_info("ClamAV 1.4.3") == DatabaseInfo(None, None)
    assert parse_database_info("ClamAV 1.4.3/27000/invalid timestamp") == (
        DatabaseInfo(27000, None)
    )


def test_database_info_asks_every_daemon(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "clamav_socket", "")
    monkeypatch.setattr(scanner_mod.settings, "clamav_hosts", "c1:3310,c2:3311")
    replies = {"c1": "ClamAV 1.4.3/27000/Mon Nov  3 08:00:00 2025"}
    seen = []

    def _client(host, port, timeout):
        seen.append((host, port, timeout))
        cd = mock.MagicMock()
        if host in replies:
            cd.version.return_value = replies[host]
        else:
            cd.version.side_effect = clamd.ConnectionError("refused")
        return cd

    monkeypatch.setattr(clamav_mod.clamd, "ClamdNetworkSocket", _client)
    assert ClamavScanner().database_info() == {
        "c1:3310": DatabaseInfo(27000, 1762156800.0),
        "c2:3311": None,
    }
    # Each daemon, with the short probe timeout (not the scan one).
    assert sorted(seen) == [
        ("c1", 3310, clamav_mod._PROBE_TIMEOUT),
        ("c2", 3311, clamav_mod._PROBE_TIMEOUT),
    ]


# --- resolve_scanners: categories union scanners ---


def test_resolve_default_uses_default_categories():
    # DEFAULT_CATEGORIES=malware, DEFAULT_SCANNERS={"malware": ["clamav"]}.
    assert resolve_scanners() == ["clamav"]


def test_resolve_by_category():
    assert resolve_scanners(categories=["malware"]) == ["clamav"]


def test_resolve_by_scanner():
    assert resolve_scanners(scanners=["clamav"]) == ["clamav"]


def test_resolve_unions_and_dedups():
    # The category expands to clamav; naming clamav again must not duplicate it.
    assert resolve_scanners(categories=["malware"], scanners=["clamav"]) == ["clamav"]


def test_resolve_rejects_unknown_category():
    with pytest.raises(ValueError, match="unknown category"):
        resolve_scanners(categories=["nsfw"])


@pytest.mark.parametrize("requested", [["bogus"], ["jcop"]])
def test_resolve_rejects_bad_scanner(requested):
    # "bogus" is unknown; "jcop" is known but unconfigured under the test config.
    with pytest.raises(ValueError):
        resolve_scanners(scanners=requested)


def test_category_map_parses_json(monkeypatch):
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["clamav", "exav"]}'
    )
    assert category_map() == {"malware": ["clamav", "exav"]}


# --- validate_registry (boot fail-fast) ---


def test_validate_registry_ok():
    validate_registry()  # the test config is consistent


# --- time budget (boot warning) ---


def test_time_budget_fits_by_default():
    # DOWNLOAD_MAX_SECONDS (300) + CLAMAV_TIMEOUT (300) == the 600 s limit.
    assert time_budget_warnings() == []


def test_time_budget_warns_per_engine_past_the_limit(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["clamav", "exav"]}'
    )
    monkeypatch.setattr(scanner_mod.settings, "exav_timeout", 930)
    (warning,) = time_budget_warnings()
    assert "exav timeout (930s)" in warning
    assert "WORKER_SCAN_TIME_LIMIT (600s)" in warning
    monkeypatch.setattr(scanner_mod.settings, "worker_scan_time_limit", 1260)
    assert time_budget_warnings() == []


def test_exav_timeout_defaults_to_clamav_timeout(monkeypatch):
    from scanners.exav import exav_timeout

    monkeypatch.setattr(scanner_mod.settings, "clamav_timeout", 42)
    assert exav_timeout() == 42
    monkeypatch.setattr(scanner_mod.settings, "exav_timeout", 930)
    assert exav_timeout() == 930


def test_empty_exav_timeout_is_unset():
    # `EXAV_TIMEOUT=` in an env file (docker compose) must not fail the boot.
    from config import Settings

    assert Settings(exav_timeout="").exav_timeout is None


def test_validate_registry_rejects_unknown_scanner(monkeypatch):
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["bogus"]}'
    )
    with pytest.raises(RuntimeError, match="unknown scanner"):
        validate_registry()


def test_validate_registry_rejects_url_size_clamav_cannot_scan(monkeypatch):
    """A download cap above libclamav's per-file ceiling with clamav as a
    default engine would let files through unscanned (clamd skips what
    exceeds it). The ceiling itself is accepted; one byte more is not."""
    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 2147483645)
    validate_registry()
    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 2147483646)
    with pytest.raises(RuntimeError, match="above what clamav can scan"):
        validate_registry()


def test_validate_registry_allows_big_downloads_with_advisory_clamav(monkeypatch):
    """An advisory clamav defers to the deciding engine past its ceiling."""
    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 3 * 1024**3)
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    monkeypatch.setattr(scanner_mod.settings, "advisory_scanners", "clamav")
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["exav", "clamav"]}'
    )
    scanner_mod._cache.pop("exav", None)
    try:
        validate_registry()
    finally:
        scanner_mod._cache.pop("exav", None)


def test_validate_registry_allows_big_downloads_without_clamav(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 3 * 1024**3)
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["exav"]}'
    )
    scanner_mod._cache.pop("exav", None)
    try:
        validate_registry()
    finally:
        scanner_mod._cache.pop("exav", None)


def test_validate_registry_rejects_category_mismatch(monkeypatch):
    # clamav declares category "malware"; listing it under "nsfw" is a misconfig.
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"nsfw": ["clamav"]}'
    )
    with pytest.raises(RuntimeError, match="declares category"):
        validate_registry()


def test_validate_registry_rejects_default_category_not_in_map(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "default_categories", "nsfw")
    with pytest.raises(RuntimeError, match="DEFAULT_CATEGORIES"):
        validate_registry()


class _ScoredScanner:
    category = "malware"
    scored = True

    def ping(self):
        return True

    def scan(self, fileobj):
        return Verdict("clean", score=0.0)


def test_validate_registry_rejects_mixed_scored_in_a_category(monkeypatch):
    # A category is one axis, so it can't mix a scored and an unscored engine.
    monkeypatch.setitem(scanner_mod._BUILDERS, "scored", _ScoredScanner)
    monkeypatch.setitem(scanner_mod._cache, "scored", _ScoredScanner())
    monkeypatch.setattr(
        scanner_mod.settings, "default_scanners", '{"malware": ["clamav", "scored"]}'
    )
    with pytest.raises(RuntimeError, match="mixes scored"):
        validate_registry()


# --- ScanReport strict aggregation + per-category reduction ---


def test_report_malware_wins():
    report = ScanReport([_malware("clamav", "clean"), _malware("jcop", "malware", "X")])
    assert report.malware
    assert not report.all_errored
    assert _kind(report) == "malware"


def test_report_all_errored():
    report = ScanReport(
        [_malware("clamav", "error", "boom"), _malware("jcop", "error", "x")]
    )
    assert report.all_errored


def test_report_one_error_is_not_all_errored():
    report = ScanReport(
        [_malware("clamav", "clean"), _malware("jcop", "error", "boom")]
    )
    assert not report.all_errored
    assert not report.malware


def test_report_one_error_axis_is_unknown():
    # One scanner clean, one errored → the axis can't be asserted clean. It
    # comes back as the sibling's failure, not as a falsely-clean answer.
    report = ScanReport(
        [_malware("clamav", "clean"), _malware("jcop", "error", "boom")]
    )
    assert _kind(report) == "error"


def test_report_partial_is_not_clean():
    """A file a scanner could not examine (encrypted container, a limit hit)
    is never asserted clean: the axis comes back ``partial``, naming the file
    as the reason, so a caller blocks it without retrying."""
    report = ScanReport([_malware("clamav", "partial", "PASSWORD-PROTECTED")])
    assert not report.malware
    assert not report.all_errored
    assert report.as_dict()["verdicts"] == {
        "malware": {"kind": "partial", "reason": "PASSWORD-PROTECTED"}
    }


def test_report_partial_next_to_clean_is_still_unknown():
    report = ScanReport(
        [
            _malware("exav", "clean"),
            _malware("clamav", "partial", "LIMITS-EXCEEDED"),
        ]
    )
    assert _kind(report) == "partial"


def test_report_partial_next_to_transient_error_is_not_a_file_error():
    # A sibling that failed transiently may still scan the file on retry:
    # don't pin the outcome on the file.
    report = ScanReport(
        [_malware("exav", "error", "down"), _malware("clamav", "partial", "X")]
    )
    assert _kind(report) == "error"


def test_report_detection_beats_partial():
    report = ScanReport(
        [_malware("exav", "malware", "Sig"), _malware("clamav", "partial", "X")]
    )
    assert _kind(report) == "malware"


# --- per-category verdicts: a scanner's own words, one level up ---


def test_verdict_clean():
    report = ScanReport([_malware("exav", "clean")])
    assert report.verdicts()["malware"].as_dict() == {"kind": "clean"}


def test_verdict_names_the_detection_and_where_it_sat():
    report = ScanReport([_malware("exav", "malware", "Sig", location="a.zip/evil.exe")])
    assert report.verdicts()["malware"].as_dict() == {
        "kind": "malware",
        "reason": "Sig",
        "location": "a.zip/evil.exe",
    }


def test_verdict_partial_carries_the_tag():
    """What the flat aggregate can only say as ``null``: the file is why."""
    report = ScanReport([_malware("exav", "partial", "PASSWORD-PROTECTED")])
    assert report.verdicts()["malware"].as_dict() == {
        "kind": "partial",
        "reason": "PASSWORD-PROTECTED",
    }


def test_verdict_error_carries_the_message():
    report = ScanReport([_malware("exav", "error", "down")])
    assert report.verdicts()["malware"].as_dict() == {"kind": "error", "reason": "down"}


def test_verdict_error_outranks_partial():
    """Both incomplete: report the retryable one, so a caller retries and only
    blocks the file if the partial is still there."""
    report = ScanReport(
        [_malware("clamav", "partial", "X"), _malware("exav", "error", "down")]
    )
    assert report.verdicts()["malware"].kind == "error"


def test_verdict_ignores_an_advisory_failure():
    report = ScanReport(
        [
            _malware("exav", "clean"),
            _malware("clamav", "partial", "LIMITS-EXCEEDED", advisory=True),
        ]
    )
    assert report.verdicts()["malware"].kind == "clean"


def test_verdict_of_a_scored_axis_keeps_the_score():
    hit = ScannerResult("nudenet", "nsfw", "flagged", "nude", score=0.93, scored=True)
    low = ScannerResult("other", "nsfw", "clean", score=0.1, scored=True)
    report = ScanReport([low, hit])
    assert report.verdicts()["nsfw"].as_dict() == {
        "kind": "flagged",
        "score": 0.93,
        "reason": "nude",
    }

    clean_only = ScanReport([low])
    assert clean_only.verdicts()["nsfw"].as_dict() == {"kind": "clean", "score": 0.1}


def test_a_category_mixing_scored_and_unscored_still_blocks_a_detection():
    """validate_registry refuses such a category, so this cannot happen from
    configuration — it pins which way the reduction fails if that guard is ever
    bypassed. The scored branch only looks at ``flagged``, so a discrete
    ``malware`` result sent down it would reduce to clean and unlock the
    download."""
    report = ScanReport(
        [
            _malware("clamav", "malware", "Eicar"),
            ScannerResult("scorer", "malware", "clean", score=0.1, scored=True),
        ]
    )

    assert report.verdicts()["malware"].kind == "malware"


def test_verdict_forwards_a_flagged_hit_on_a_discrete_axis():
    """``flagged`` belongs to a scored axis, but ``validate_registry`` only makes
    a category agree on scored-ness — nothing stops an unscored engine reporting
    one. Reducing it to ``clean`` would unlock a download on a detection, so it
    keeps its own word: blocking for a caller that knows it, unknown-and-so
    blocking for one that does not."""
    report = ScanReport([_malware("exav", "flagged", "nsfw")])
    assert report.verdicts()["malware"].as_dict() == {
        "kind": "flagged",
        "reason": "nsfw",
    }
    assert report.detected


def test_verdict_malware_outranks_a_flagged_hit_on_the_same_axis():
    """The precedence holds within the detections: a virus is the more specific
    thing to report, and the one a caller acts on."""
    report = ScanReport(
        [_malware("clamav", "flagged", "nsfw"), _malware("exav", "malware", "Sig")]
    )
    assert report.verdicts()["malware"].as_dict() == {
        "kind": "malware",
        "reason": "Sig",
    }


def test_verdict_of_a_scoreless_flagged_hit_carries_no_score():
    """A threshold-only backend can flag without a number. Reducing the axis
    must not raise on the empty set of scores — the axis is flagged either way,
    and a missing score is not a zero one."""
    report = ScanReport(
        [ScannerResult("nudenet", "nsfw", "flagged", "porn", scored=True)]
    )
    assert report.as_dict()["verdicts"]["nsfw"] == {"kind": "flagged", "reason": "porn"}


def test_verdict_of_an_incomplete_scored_axis_has_no_score():
    """Never 0.0, and never a partial max: the axis is simply not asserted."""
    report = ScanReport(
        [
            ScannerResult("other", "nsfw", "clean", score=0.1, scored=True),
            ScannerResult("nudenet", "nsfw", "error", "down", scored=True),
        ]
    )
    assert report.verdicts()["nsfw"].as_dict() == {"kind": "error", "reason": "down"}


def test_report_is_verdicts_and_the_breakdown_behind_them():
    report = ScanReport([_malware("exav", "partial", "PASSWORD-PROTECTED")])
    assert report.as_dict() == {
        "verdicts": {"malware": {"kind": "partial", "reason": "PASSWORD-PROTECTED"}},
        "scanners": [
            {
                "scanner": "exav",
                "category": "malware",
                "kind": "partial",
                "reason": "PASSWORD-PROTECTED",
                "time": 0.0,
            }
        ],
    }


def test_verdicts_cover_every_category_that_ran():
    report = ScanReport(
        [
            _malware("exav", "malware", "Sig"),
            ScannerResult("nudenet", "nsfw", "error", "down", scored=True),
        ]
    )
    assert {c: v.kind for c, v in report.verdicts().items()} == {
        "malware": "malware",
        "nsfw": "error",
    }


# --- advisory scanners: they inform, a deciding scanner asserts ---


def test_advisory_incomplete_is_ignored_when_a_deciding_scanner_is_clean():
    """clamav next to exav past clamav's ceiling: exav read the whole file."""
    report = ScanReport(
        [
            _malware("exav", "clean"),
            _malware("clamav", "partial", "LIMITS-EXCEEDED", advisory=True),
        ]
    )
    d = report.as_dict()
    assert d["verdicts"]["malware"] == {"kind": "clean"}
    assert d["scanners"][1]["advisory"] is True
    assert "advisory" not in d["scanners"][0]


def test_advisory_transient_error_is_ignored_too():
    report = ScanReport(
        [_malware("exav", "clean"), _malware("clamav", "error", "down", advisory=True)]
    )
    assert _kind(report) == "clean"
    assert not report.all_errored


def test_advisory_detection_still_wins():
    report = ScanReport(
        [_malware("exav", "clean"), _malware("clamav", "malware", "Sig", advisory=True)]
    )
    assert _kind(report) == "malware"


def test_advisory_does_not_rescue_a_deciding_scanner_that_did_not_complete():
    report = ScanReport(
        [
            _malware("exav", "partial", "PASSWORD-PROTECTED"),
            _malware("clamav", "clean", advisory=True),
        ]
    )
    assert _kind(report) == "partial"


def test_all_errored_looks_at_deciding_scanners_only():
    """The deciding engine down and the advisory one fine: nothing that can
    assert a verdict scanned the file, so the job is retried as a whole."""
    report = ScanReport(
        [_malware("exav", "error", "down"), _malware("clamav", "clean", advisory=True)]
    )
    assert report.all_errored
    report = ScanReport(
        [_malware("exav", "clean"), _malware("clamav", "error", "down", advisory=True)]
    )
    assert not report.all_errored


def test_an_advisory_detection_survives_a_deciding_failure():
    """The deciding engine is down and the advisory one found a signature. A
    retry cannot make that truer, and reporting "scan unavailable" for a file
    we know is infected would be worse than reporting the detection. The
    asymmetry is the point — an advisory *clean* in the same spot still leaves
    the job all-errored (see the test above)."""
    report = ScanReport(
        [
            _malware("exav", "error", "down"),
            _malware("clamav", "malware", "Sig", advisory=True),
        ]
    )
    assert not report.all_errored
    assert _kind(report) == "malware"


def test_size_cap_check_covers_a_request_deciding_with_advisory_clamav(monkeypatch):
    """Boot lets an advisory clamav sit next to a cap above its ceiling; a
    request naming clamav alone makes it decide, and is refused."""
    monkeypatch.setattr(scanner_mod.settings, "max_url_size", 3 * 1024**3)
    monkeypatch.setattr(scanner_mod.settings, "advisory_scanners", "clamav")
    cap = scanner_mod.settings.max_url_size
    with pytest.raises(ValueError, match="clamav cannot decide"):
        scanner_mod.assert_size_cap_decidable(["clamav"], cap, "MAX_URL_SIZE")
    scanner_mod.assert_size_cap_decidable(["exav", "clamav"], cap, "X")  # exav decides
    scanner_mod.assert_size_cap_decidable(["clamav"], 1024, "X")  # under the ceiling


def test_validate_registry_rejects_upload_cap_clamav_cannot_scan(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "max_upload_size", 3 * 1024**3)
    with pytest.raises(RuntimeError, match=r"MAX_UPLOAD_SIZE .* above what clamav"):
        validate_registry()


def test_advisory_scanner_running_alone_decides():
    report = ScanReport([_malware("clamav", "partial", "X", advisory=True)])
    assert _kind(report) == "partial"
    report = ScanReport([_malware("clamav", "clean", advisory=True)])
    assert _kind(report) == "clean"


def test_run_scanners_marks_advisory_results(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "advisory_scanners", "clamav, exav")
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    scanner_mod._cache.pop("exav", None)
    try:
        with mock.patch.object(ExavScanner, "scan", return_value=Verdict("clean")):
            report = run_scanners(["exav"], lambda: io.BytesIO(b"x"))
    finally:
        scanner_mod._cache.pop("exav", None)
    assert report.results[0].advisory is True


def test_validate_registry_rejects_unknown_advisory_scanner(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "advisory_scanners", "bogus")
    with pytest.raises(RuntimeError, match="ADVISORY_SCANNERS names unknown"):
        validate_registry()


def test_report_as_dict_omits_null_reason():
    d = ScanReport([_malware("clamav", "clean", None, time=0.01)]).as_dict()
    assert d["verdicts"]["malware"] == {"kind": "clean"}
    assert "reason" not in d["scanners"][0]
    assert "location" not in d["scanners"][0]
    assert d["scanners"][0]["scanner"] == "clamav"
    assert d["scanners"][0]["category"] == "malware"


def test_report_surfaces_location():
    d = ScanReport(
        [ScannerResult("exav", "malware", "malware", "Sig", location="a.zip/e.exe")]
    ).as_dict()
    assert d["verdicts"]["malware"]["location"] == "a.zip/e.exe"
    assert d["scanners"][0]["location"] == "a.zip/e.exe"


# --- per-category verdicts across axes ---


def test_report_scored_axis_reduces_by_max():
    report = ScanReport(
        [
            _malware("clamav", "clean"),
            ScannerResult("nudenet", "nsfw", "flagged", "porn", score=0.9, scored=True),
            ScannerResult("othernsfw", "nsfw", "clean", score=0.4, scored=True),
        ]
    )
    d = report.as_dict()
    assert d["verdicts"]["malware"] == {"kind": "clean"}
    assert d["verdicts"]["nsfw"]["score"] == 0.9  # max across the nsfw axis
    assert d["scanners"][1]["score"] == 0.9


def test_report_scored_axis_has_no_score_when_nothing_scored():
    # An nsfw scanner that errored contributes no score → the verdict
    # carries none at all, rather than 0.0 ("definitely not").
    report = ScanReport(
        [ScannerResult("nudenet", "nsfw", "error", "boom", scored=True)]
    )
    assert "score" not in report.as_dict()["verdicts"]["nsfw"]


def test_report_scored_axis_drops_the_score_on_one_error():
    # A scored scanner errored (no detection) → unknown, not the survivors' max
    # (which could understate it) — mirrors the discrete malware axis.
    report = ScanReport(
        [
            ScannerResult("nsfw1", "nsfw", "clean", score=0.2, scored=True),
            ScannerResult("nsfw2", "nsfw", "error", "boom", scored=True),
        ]
    )
    assert "score" not in report.as_dict()["verdicts"]["nsfw"]


def test_report_scored_axis_detection_wins_over_error():
    # A flagged detection stands even if a sibling errored (like malware=True).
    report = ScanReport(
        [
            ScannerResult("nsfw1", "nsfw", "flagged", "porn", score=0.95, scored=True),
            ScannerResult("nsfw2", "nsfw", "error", "boom", scored=True),
        ]
    )
    assert report.as_dict()["verdicts"]["nsfw"]["score"] == 0.95


# --- ClamavScanner: raw INSTREAM reply -> Verdict ---


def _clamd_scan(status, reason):
    sc = ClamavScanner()
    cd = mock.MagicMock()
    cd.instream.return_value = {"stream": (status, reason)}
    with mock.patch.object(sc, "_client", return_value=cd):
        return sc.scan(b"data")


def test_clamd_clean():
    assert _clamd_scan("OK", None).kind == "clean"


def test_clamd_malware():
    v = _clamd_scan("FOUND", "Eicar-Test-Signature")
    assert v.malware
    assert v.reason == "Eicar-Test-Signature"


@pytest.mark.parametrize(
    "limit", ["MaxScanTime", "MaxFileSize", "MaxScanSize", "MaxRecursion"]
)
def test_clamd_limit_alert_is_partial_not_malware(limit):
    """AlertExceedsMax turns a stopped scan into a FOUND named after the limit;
    the file was not fully examined, which is neither clean nor a detection."""
    v = _clamd_scan("FOUND", f"Heuristics.Limits.Exceeded.{limit}")
    assert v.kind == "partial"
    assert v.reason == "LIMITS-EXCEEDED"
    assert not v.malware


def test_clamav_error_tag_not_preserved():
    # Stock clamd never emits exav's structured tags, so the base — which knows
    # nothing about them — surfaces a generic UNSCANNABLE.
    v = _clamd_scan("ERROR", "PASSWORD-PROTECTED")
    assert v.kind == "partial"
    assert v.reason == "UNSCANNABLE"


@pytest.mark.parametrize("reason", ["Encrypted.PDF", "Broken archive"])
def test_clamd_untagged_error_is_partial(reason):
    v = _clamd_scan("ERROR", reason)
    assert v.kind == "partial"
    assert v.reason == "UNSCANNABLE"


@pytest.mark.parametrize(
    "reason",
    [
        "Can't allocate memory",
        "Time limit reached",
        "No space left on device",
        "TIMEOUT",
    ],
)
def test_clamd_transient_error_raises(reason):
    with pytest.raises(ScannerError):
        _clamd_scan("ERROR", reason)


def test_clamd_connection_error_raises_scanner_error():
    """A ConnectionError is the daemon being down — or clamd closing the
    socket after the stream went through (the client reports that as a read
    error), so the message names both."""
    sc = ClamavScanner()
    cd = mock.MagicMock()
    cd.instream.side_effect = clamd.ConnectionError("down")
    with mock.patch.object(sc, "_client", return_value=cd):
        with pytest.raises(ScannerError, match=r"unreachable.*StreamMaxLength"):
            sc.scan(b"data")


def test_clamd_empty_reply_names_the_size_limit():
    """clamd closing without a reply makes the client return None."""
    sc = ClamavScanner()
    cd = mock.MagicMock()
    cd.instream.return_value = None
    with mock.patch.object(sc, "_client", return_value=cd):
        with pytest.raises(ScannerError, match="StreamMaxLength"):
            sc.scan(b"data")


@pytest.mark.parametrize(
    "exc",
    [
        BrokenPipeError(32, "Broken pipe"),
        ConnectionResetError(),
        clamd.BufferTooLongError("INSTREAM size limit exceeded. ERROR"),
    ],
)
def test_clamd_closing_the_stream_names_the_size_limit(exc):
    """When INSTREAM passes StreamMaxLength, clamd either answers "size limit
    exceeded" (BufferTooLongError) or drops the socket so the client dies on
    send(). Both must surface as a transient ScannerError pointing at the
    limit, not as an anonymous "internal error" crash."""
    sc = ClamavScanner()
    cd = mock.MagicMock()
    cd.instream.side_effect = exc
    with mock.patch.object(sc, "_client", return_value=cd):
        with pytest.raises(ScannerError, match="StreamMaxLength"):
            sc.scan(b"data")


# --- host pools + backends ---


def test_parse_hosts():
    assert parse_hosts("a:3310, b:3311 ,c") == [("a", 3310), ("b", 3311), ("c", 3310)]


def test_clamav_hosts_balances_per_scan(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "clamav_hosts", "h1:3310,h2:3311")
    sc = ClamavScanner()
    _, hosts = sc._endpoints()
    assert set(hosts) == {("h1", 3310), ("h2", 3311)}


def test_exav_requires_hosts(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "")
    with pytest.raises(RuntimeError):
        ExavScanner()


def test_exav_uses_its_own_pool_and_skips_version(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    sc = ExavScanner()
    assert isinstance(sc, ClamavScanner)  # reuses the host-pool + ping plumbing
    assert sc._endpoints() == (None, [("exav1", 3310)])
    assert sc.database_info() == {}


# --- exav EXINSTREAM JSON verdict parsing ---


def test_exav_parse_clean():
    assert ExavScanner._parse_verdict('{"status":"OK","v":1}').kind == "clean"


def test_exav_parse_malware_top_level():
    v = ExavScanner._parse_verdict('{"signature":"Eicar","status":"FOUND","v":1}')
    assert v.kind == "malware"
    assert v.reason == "Eicar"
    assert v.location is None


def test_exav_parse_malware_with_location():
    v = ExavScanner._parse_verdict(
        '{"location":"a.zip/dir/e.exe","signature":"Eicar","status":"FOUND","v":1}'
    )
    assert v.reason == "Eicar"
    assert v.location == "a.zip/dir/e.exe"


@pytest.mark.parametrize(
    "category", ["PASSWORD-PROTECTED", "LIMITS-EXCEEDED", "UNSCANNABLE"]
)
def test_exav_parse_partial_status(category):
    v = ExavScanner._parse_verdict(
        f'{{"category":"{category}","reason":"encrypted ZIP member",'
        f'"status":"PARTIAL","v":1}}'
    )
    assert v.kind == "partial"
    assert v.reason == category


def test_exav_parse_error_raises():
    with pytest.raises(ScannerError, match="oom"):
        ExavScanner._parse_verdict('{"reason":"oom","status":"ERROR","v":1}')


def test_exav_parse_unknown_command_raises():
    with pytest.raises(ScannerError, match="EXINSTREAM"):
        ExavScanner._parse_verdict("UNKNOWN COMMAND\n")


@pytest.mark.parametrize("raw", ["not json", '{"status":"WEIRD","v":1}'])
def test_exav_parse_bad_reply_raises(raw):
    with pytest.raises(ScannerError):
        ExavScanner._parse_verdict(raw)


def test_exav_scan_over_exinstream(monkeypatch):
    # scan() streams over EXINSTREAM and maps the JSON reply, location included.
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    sc = ExavScanner()
    reply = '{"location":"a.zip/e.exe","signature":"Eicar","status":"FOUND","v":1}'
    with mock.patch.object(sc, "_client") as client:
        client.return_value.exinstream.return_value = reply
        v = sc.scan(b"data")
    assert v.kind == "malware"
    assert v.reason == "Eicar"
    assert v.location == "a.zip/e.exe"


def test_resolve_accepts_configured_exav(monkeypatch):
    monkeypatch.setattr(scanner_mod.settings, "exav_hosts", "exav1:3310")
    scanner_mod._cache.pop("exav", None)
    try:
        assert resolve_scanners(scanners=["clamav", "exav"]) == ["clamav", "exav"]
    finally:
        scanner_mod._cache.pop("exav", None)


# --- parallel run_scanners ---


class _FakeScanner:
    category = "malware"
    scored = False

    def scan(self, fileobj):
        assert fileobj.read() == b"payload"  # each scanner gets its own handle at 0
        return Verdict("clean")


def test_run_scanners_runs_each_on_its_own_handle(monkeypatch):
    monkeypatch.setitem(scanner_mod._cache, "a", _FakeScanner())
    monkeypatch.setitem(scanner_mod._cache, "b", _FakeScanner())
    monkeypatch.setitem(scanner_mod._BUILDERS, "a", _FakeScanner)
    monkeypatch.setitem(scanner_mod._BUILDERS, "b", _FakeScanner)

    report = run_scanners(["a", "b"], lambda: io.BytesIO(b"payload"))
    assert [r.scanner for r in report.results] == ["a", "b"]  # order preserved
    assert all(r.kind == "clean" for r in report.results)


class _CrashScanner:
    category = "malware"
    scored = False

    def scan(self, fileobj):
        raise ValueError("boom")  # a backend bug — NOT a ScannerError


def test_run_scanners_isolates_a_backend_crash(monkeypatch):
    # A backend raising something other than ScannerError becomes an error
    # result, not a 500 that aborts its siblings.
    monkeypatch.setitem(scanner_mod._cache, "crash", _CrashScanner())
    monkeypatch.setitem(scanner_mod._BUILDERS, "crash", _CrashScanner)
    monkeypatch.setitem(scanner_mod._cache, "ok", _FakeScanner())
    monkeypatch.setitem(scanner_mod._BUILDERS, "ok", _FakeScanner)

    report = run_scanners(["crash", "ok"], lambda: io.BytesIO(b"payload"))
    crash, ok = report.results
    assert crash.kind == "error"
    assert "internal error" in crash.reason
    assert ok.kind == "clean"  # sibling still ran
