"""Backend-agnostic scanner interface and multi-scanner orchestration.

The service scans a file across one or more **categories** (axes of judgment,
e.g. ``malware`` / ``nsfw``) and reports a per-scanner breakdown plus a
per-category aggregate. Each scanner declares the category it feeds and returns a
normalized :class:`Verdict`; the app and worker never see the engine. Concrete
scanners live in ``scanners/`` and are registered by public name in
:data:`_BUILDERS` — ``clamav`` / ``exav`` (the clamd wire protocol) and ``jcop``
(an HTTP service). A future engine implements :class:`Scanner`, sets its
``category``, and adds a builder here.

A request selects work with two selectors that **union** into one scanner set:
``?categories=`` (intent — the deployment picks engines via the
``DEFAULT_SCANNERS`` map) and ``?scanners=`` (explicit engines). When it names
neither, ``DEFAULT_CATEGORIES`` is used. Within a category, results are combined
**strictly** (clean only if every scanner scanned in full and found nothing);
see :class:`ScanReport`. See ``docs/categories.md`` for the full design.
"""

import contextlib
import json
import logging
import timeit
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import metrics
from config import get_settings

logger = logging.getLogger("file-scanner")
settings = get_settings()

# libclamav's ceiling on one file, INT_MAX - 2: MaxFileSize / MaxScanSize
# above it are clamped ("File size limit set to 2147483645 bytes"), and a
# bigger file is skipped rather than scanned.
CLAMAV_MAX_FILE_BYTES = 2**31 - 3


class ScannerError(Exception):
    """A transient scanner/infrastructure failure — a retry may succeed.

    Raised by :meth:`Scanner.scan` when the scan could not be *carried out*
    (engine unreachable, out of memory, hit a runtime limit). It is distinct
    from a :class:`Verdict` of ``partial``, which is a permanent property of
    the file itself.
    """


@dataclass
class Verdict:
    """Normalized result of scanning one file. ``kind`` is one of:

    - ``clean``       — scanned in full, nothing detected.
    - ``malware``     — a detection; ``reason`` is the signature/rule name.
    - ``flagged``     — a content-policy hit on a *scored* axis (e.g. nsfw) whose
      ``score`` is at/above the backend's threshold; ``reason`` is a label.
    - ``partial``     — could NOT be fully scanned (encrypted, undecodable,
      over a limit). Permanent for this file, so never retried and never clean.
      ``reason`` is a short tag (e.g. ``PASSWORD-PROTECTED``, ``UNSCANNABLE``).

    ``score`` is the raw confidence for a scored axis (0.0-1.0), ``None`` for a
    discrete axis like malware. ``location`` is the inner path of the matched
    member within a container (e.g. ``a.zip/dir/evil.exe``) when the backend can
    report it (exav); ``None`` otherwise.
    """

    kind: str
    reason: str | None = None
    score: float | None = None
    location: str | None = None

    @property
    def malware(self) -> bool:
        return self.kind == "malware"


def clean() -> Verdict:
    return Verdict("clean")


def malware(signature: str | None) -> Verdict:
    return Verdict("malware", signature)


def partial(tag: str) -> Verdict:
    return Verdict("partial", tag)


class Scanner(ABC):
    """A pluggable file scanner. Implementations live in ``scanners/``.

    ``category`` is the axis this scanner feeds (``malware``, ``nsfw``, …) — it
    determines which ``verdicts`` entry the scanner's result aggregates into.
    ``scored`` is True for probabilistic axes that report a numeric ``score``
    (reduced by ``max`` across the category); False for discrete detection axes
    like malware (reduced by ``any``).

    **No shipped backend sets ``scored``**: clamav, exav and jcop all feed the
    discrete ``malware`` axis. The scored path is complete and tested (see
    ``docs/categories.md``), but every scored branch below is unreachable until
    a scored backend lands — do not read it as dead code, and do not assume it
    is exercised in production either.
    """

    category: str = "malware"
    scored: bool = False

    @abstractmethod
    def ping(self) -> bool:
        """Return True if the scanner is reachable and healthy."""

    @abstractmethod
    def scan(self, fileobj) -> Verdict:
        """Scan a file-like object and return a :class:`Verdict`.

        Raises :class:`ScannerError` if the scan could not be carried out
        (transient — the caller may retry).
        """


# --- Per-scanner result + combined report ---


@dataclass
class ScannerResult:
    """One scanner's outcome for a file.

    ``kind`` is one of {clean, malware, flagged, partial, error}; ``error`` is a
    transient failure to *carry out* the scan (from :class:`ScannerError`).
    ``reason`` carries the signature (malware), the label (flagged), the tag
    (partial), or the message (error). ``category`` is the axis the scanner
    feeds and ``score`` the raw confidence for a scored axis (else ``None``).
    ``scored`` mirrors the scanner's flag so the report can pick the right
    per-category reduction. ``time`` is the scan duration in seconds.
    """

    scanner: str
    category: str
    kind: str
    reason: str | None = None
    score: float | None = None
    location: str | None = None
    time: float = 0.0
    scored: bool = False
    # Runs for information: its detection counts, its failure to examine the
    # file does not (see ADVISORY_SCANNERS).
    advisory: bool = False

    @property
    def incomplete(self) -> bool:
        """The scanner did not examine the whole file — transiently (``error``)
        or as a property of the file (``partial``)."""
        return self.kind in ("error", "partial")

    def as_dict(self) -> dict:
        d = {
            "scanner": self.scanner,
            "category": self.category,
            "kind": self.kind,
            "time": round(self.time, 4),
        }
        if self.advisory:
            d["advisory"] = True
        if self.score is not None:
            d["score"] = round(self.score, 4)
        if self.reason is not None:
            d["reason"] = self.reason
        if self.location is not None:
            d["location"] = self.location
        return d


@dataclass
class CategoryVerdict:
    """One category's outcome — the axis-level counterpart of a
    :class:`ScannerResult`, carrying the same ``kind`` vocabulary so the same
    five words run from a backend's reply to the caller's response.

    ``reason`` is the signature (malware), the label (flagged), the tag
    (partial) or the message (error). ``score`` is the reduced confidence of a
    scored axis (``None`` on a discrete one, or when nothing scored) and
    ``location`` the matched member's inner path when a backend reported one.
    """

    kind: str
    reason: str | None = None
    score: float | None = None
    location: str | None = None

    def as_dict(self) -> dict:
        d = {"kind": self.kind}
        if self.score is not None:
            d["score"] = round(self.score, 4)
        if self.reason is not None:
            d["reason"] = self.reason
        if self.location is not None:
            d["location"] = self.location
        return d


@dataclass
class ScanReport:
    """The combined outcome of running several scanners on one file.

    The response is :meth:`verdicts` — the per-category answer in the
    scanners' own vocabulary (``clean`` / ``malware`` / ``flagged`` /
    ``partial`` / ``error``) — plus the per-scanner breakdown. An axis used to
    be reported as a scalar in its native type as well (bool, float, or
    ``None``); that form could not say *why* an answer was missing, so it
    needed an ``error_kind`` beside it to tell "the engines failed" from "this
    file cannot be read". The verdict says it outright, and is the only form
    on the wire.
    """

    results: list[ScannerResult] = field(default_factory=list)

    @property
    def malware(self) -> bool:
        """Any scanner detected malware (a detection always wins)."""
        return any(r.kind == "malware" for r in self.results)

    @property
    def detected(self) -> bool:
        """Any scanner found something — advisory ones included, on any axis."""
        return any(r.kind in ("malware", "flagged") for r in self.results)

    @property
    def all_errored(self) -> bool:
        """Nothing usable came out of this scan: every deciding scanner failed
        transiently, and no scanner detected anything.

        A detection stands on its own, whichever scanner made it. It is a
        positive fact about the file that a retry cannot improve on, and
        throwing it away to retry would answer "scan unavailable" for a file
        we already know is infected. The converse does not hold: an advisory
        ``clean`` next to a deciding failure asserts nothing about the file,
        so it never rescues the job.
        """
        if self.detected:
            return False
        deciding = [
            r
            for results in self._by_category().values()
            for r in self._deciding(results)
        ]
        return bool(deciding) and all(r.kind == "error" for r in deciding)

    def _by_category(self) -> dict[str, list[ScannerResult]]:
        """Results grouped by category, in first-seen order."""
        grouped: dict[str, list[ScannerResult]] = {}
        for result in self.results:
            grouped.setdefault(result.category, []).append(result)
        return grouped

    @staticmethod
    def _deciding(results: list[ScannerResult]) -> list[ScannerResult]:
        """The non-advisory results — or all of them when only advisory
        scanners ran: advisory means "defer to a deciding sibling", not
        "cannot block"."""
        return [r for r in results if not r.advisory] or results

    def verdicts(self) -> dict[str, CategoryVerdict]:
        """Per-category verdict, in first-seen order — the axis-level answer,
        in the same five words a scanner reports.

        Two rules decide it, and the loop below is only their implementation:

        **Precedence** ``malware`` (or ``flagged``) > ``error`` > ``partial`` >
        ``clean``. **Scope** a detection counts from *any* scanner, advisory
        included; not having read the whole file (``error`` / ``partial``)
        counts only from the deciding ones (:meth:`_deciding`).

        The scope asymmetry is deliberate: a detection is a fact about the file
        that no other engine can soften, while an advisory engine's failure
        says nothing at all. Within the incomplete ones, ``error`` outranks
        ``partial`` because it is the retryable one — a retry that comes back
        ``partial`` blocks the file then, whereas leading with ``partial``
        would block it permanently on what may be a passing outage. ``clean``
        is last: it is the only word requiring every deciding engine to have
        read the file in full.
        """
        verdicts: dict[str, CategoryVerdict] = {}
        for category, results in self._by_category().items():
            # The scanners that decide this axis and did not read the whole
            # file — empty means everything that counts examined it, so the
            # axis may be asserted. ``blocker`` is the one to report: an
            # ``error`` if any, else a ``partial`` (the precedence above).
            unfinished = [r for r in self._deciding(results) if r.incomplete]
            blocker = next(
                (r for r in unfinished if r.kind == "error"),
                unfinished[0] if unfinished else None,
            )
            # Scored axis (nsfw and the like); no shipped backend uses one.
            # ``all``, not ``any``: a mixed category would otherwise send a
            # discrete ``malware`` down a branch that only reads ``flagged``.
            if results and all(r.scored for r in results):
                scores = [r.score for r in results if r.score is not None]
                hits = [r for r in results if r.kind == "flagged"]
                if hits:
                    top = max(hits, key=lambda r: r.score or 0.0)
                    # ``scores`` is empty with a threshold-only backend:
                    # fall back to the top hit's own. None, not 0.0 — the
                    # axis is flagged either way.
                    verdict = CategoryVerdict(
                        "flagged", top.reason, max(scores, default=top.score)
                    )
                elif blocker:
                    verdict = CategoryVerdict(blocker.kind, blocker.reason)
                else:
                    # Highest score seen, or none at all when nothing
                    # scored — never 0.0, which reads as "definitely not".
                    verdict = CategoryVerdict(
                        "clean", score=max(scores) if scores else None
                    )
            elif detections := [r for r in results if r.kind in ("malware", "flagged")]:
                # Each detection keeps its own word: ``flagged`` is a
                # content-policy hit, not a virus. ``malware`` wins when both
                # are present.
                top = next(
                    (r for r in detections if r.kind == "malware"), detections[0]
                )
                verdict = CategoryVerdict(top.kind, top.reason, location=top.location)
            elif blocker:
                verdict = CategoryVerdict(blocker.kind, blocker.reason)
            else:
                verdict = CategoryVerdict("clean")
            verdicts[category] = verdict
        return verdicts

    def as_dict(self) -> dict:
        return {
            "verdicts": {c: v.as_dict() for c, v in self.verdicts().items()},
            "scanners": [r.as_dict() for r in self.results],
        }


# --- Registry & orchestration ---


def _build_clamav() -> Scanner:
    from scanners.clamav import ClamavScanner

    return ClamavScanner()


def _build_exav() -> Scanner:
    from scanners.exav import ExavScanner

    return ExavScanner()


def _build_jcop() -> Scanner:
    from scanners.jcop import JcopScanner

    return JcopScanner()


# Public scanner name → builder.
_BUILDERS = {
    "clamav": _build_clamav,
    "exav": _build_exav,
    "jcop": _build_jcop,
}

_cache: dict[str, Scanner] = {}


def get_scanner(name: str) -> Scanner:
    """Return the (cached) scanner for ``name``.

    Raises ``KeyError`` for an unknown name, or ``RuntimeError`` if the backend
    exists but isn't configured (e.g. ``jcop`` without credentials).
    """
    if name not in _cache:
        # KeyError if unknown; may raise RuntimeError if unconfigured.
        _cache[name] = _BUILDERS[name]()
    return _cache[name]


def category_map() -> dict[str, list[str]]:
    """Parse the ``DEFAULT_SCANNERS`` JSON map (``{category: [scanners]}``).

    This is the deployment's composition + availability map: its keys are the
    categories a ``?categories=`` request can select. Read on each call so tests
    can monkeypatch ``settings``. Malformed JSON raises ``RuntimeError``; that is
    caught at boot by :func:`validate_registry` (fail-fast), so request paths can
    assume a well-formed map.
    """
    raw = (settings.default_scanners or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"DEFAULT_SCANNERS must be JSON {{category: [scanners]}}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise RuntimeError(
            "DEFAULT_SCANNERS must be a JSON object {category: [scanners]}"
        )
    return {str(cat): list(names) for cat, names in data.items()}


def _default_categories() -> list[str]:
    return [c.strip() for c in settings.default_categories.split(",") if c.strip()]


def resolve_scanners(
    categories: list[str] | None = None, scanners: list[str] | None = None
) -> list[str]:
    """Resolve a request's ``categories`` union ``scanners`` into an ordered,
    de-duplicated scanner-name list.

    ``categories`` expand through :func:`category_map`; ``scanners`` are added
    verbatim. When the request names neither, ``DEFAULT_CATEGORIES`` is used.
    Raises ``ValueError`` (→ 400) for an empty selection, an unknown category or
    scanner, or a backend that isn't configured on this deployment.
    """
    cat_map = category_map()
    if not categories and not scanners:
        categories = _default_categories()

    names: list[str] = []
    for cat in categories or []:
        if cat not in cat_map:
            raise ValueError(f"unknown category {cat!r}; available: {sorted(cat_map)}")
        names.extend(cat_map[cat])
    names.extend(scanners or [])

    # De-dup, preserving first-seen order (a scanner may arrive via both paths).
    deduped = list(dict.fromkeys(names))
    if not deduped:
        raise ValueError(
            "no scanners selected (DEFAULT_CATEGORIES / DEFAULT_SCANNERS empty?)"
        )
    for name in deduped:
        if name not in _BUILDERS:
            raise ValueError(
                f"unknown scanner {name!r}; available: {sorted(_BUILDERS)}"
            )
        try:
            get_scanner(name)  # surface an unconfigured backend now, not mid-scan
        except RuntimeError as exc:
            raise ValueError(f"scanner {name!r} is not available: {exc}") from exc
    return deduped


def advisory_scanners() -> frozenset[str]:
    """Engine names from ``ADVISORY_SCANNERS`` (see :class:`ScannerResult`)."""
    raw = settings.advisory_scanners or ""
    return frozenset(n.strip() for n in raw.split(",") if n.strip())


def deciding_scanners(names: list[str]) -> list[str]:
    """The engines that decide a scan by ``names``: the non-advisory ones, or
    all of them when only advisory engines were named (see
    :meth:`ScanReport._deciding`)."""
    advisory = advisory_scanners()
    return [n for n in names if n not in advisory] or list(names)


def assert_size_cap_decidable(names: list[str], cap: int, cap_name: str) -> None:
    """Refuse a selection clamav would decide on a file it cannot scan in
    full: past CLAMAV_MAX_FILE_BYTES clamd skips the file and reports it
    clean. ``cap`` is the size the endpoint admits (MAX_URL_SIZE for an async
    scan, MAX_UPLOAD_SIZE for a sync one). Boot checks the default selection;
    this covers a request naming clamav alone while it is advisory. Raises
    ``ValueError`` (→ 400)."""
    if cap > CLAMAV_MAX_FILE_BYTES and "clamav" in deciding_scanners(names):
        raise ValueError(
            f"clamav cannot decide a scan with {cap_name} above "
            f"{CLAMAV_MAX_FILE_BYTES} bytes: name a deciding engine next to it"
        )


def validate_registry() -> None:
    """Fail-fast boot check of the category configuration (called at startup).

    Ensures ``DEFAULT_SCANNERS`` parses, every listed engine exists, is
    configured, declares the category it is listed under, and that a category
    doesn't mix scored and unscored engines (it must be a single axis type); and
    that every ``DEFAULT_CATEGORIES`` entry is a known category. Raises
    ``RuntimeError``.
    """
    cat_map = category_map()
    for cat, names in cat_map.items():
        if not names:
            raise RuntimeError(f"DEFAULT_SCANNERS[{cat!r}] is empty")
        for name in names:
            if name not in _BUILDERS:
                raise RuntimeError(
                    f"DEFAULT_SCANNERS[{cat!r}] names unknown scanner {name!r}; "
                    f"available: {sorted(_BUILDERS)}"
                )
            try:
                scanner = get_scanner(name)
            except RuntimeError as exc:
                raise RuntimeError(
                    f"scanner {name!r} in DEFAULT_SCANNERS[{cat!r}] "
                    f"is not configured: {exc}"
                ) from exc
            if scanner.category != cat:
                raise RuntimeError(
                    f"scanner {name!r} declares category {scanner.category!r} "
                    f"but is listed under {cat!r} in DEFAULT_SCANNERS"
                )
        # A category is one axis, so its engines must agree on scored-ness —
        # otherwise ScanReport.verdicts() can't pick a single reduction.
        if len({get_scanner(name).scored for name in names}) > 1:
            raise RuntimeError(
                f"DEFAULT_SCANNERS[{cat!r}] mixes scored and unscored scanners; "
                "a category must be a single axis type"
            )
    for cat in _default_categories():
        if cat not in cat_map:
            raise RuntimeError(
                f"DEFAULT_CATEGORIES names {cat!r}, absent from DEFAULT_SCANNERS "
                f"(configured: {sorted(cat_map)})"
            )
    for name in advisory_scanners():
        if name not in _BUILDERS:
            raise RuntimeError(
                f"ADVISORY_SCANNERS names unknown scanner {name!r}; "
                f"available: {sorted(_BUILDERS)}"
            )
    # clamd cannot scan past CLAMAV_MAX_FILE_BYTES whatever its MaxFileSize
    # says (libclamav clamps it), and skips — reports clean — what it will
    # not scan. Accepting bigger downloads with clamav deciding a category
    # is a silent hole; an advisory clamav defers to the engine that does.
    clamav_decides = any(
        "clamav" in deciding_scanners(names) for names in cat_map.values()
    )
    for cap_name, cap in (
        ("MAX_URL_SIZE", settings.max_url_size),
        ("MAX_UPLOAD_SIZE", settings.max_upload_size),
    ):
        if cap > CLAMAV_MAX_FILE_BYTES and clamav_decides:
            raise RuntimeError(
                f"{cap_name} ({cap}) is above what clamav can scan "
                f"({CLAMAV_MAX_FILE_BYTES} bytes): lower it, or drop clamav "
                "from DEFAULT_SCANNERS or make it advisory (exav streams any size)"
            )


def engine_time_budget(name: str) -> int:
    """The longest (s) an engine can hold a scan before failing it: the socket
    timeout of the clamd-protocol engines, jcop's total submit budget. A
    socket timeout bounds each wait for the daemon's reply, so it is the
    reply-wait that matters for a large file (the stream itself goes at
    network speed)."""
    if name == "clamav":
        return settings.clamav_timeout
    if name == "exav":
        from scanners.exav import exav_timeout

        return exav_timeout()
    if name == "jcop":
        return settings.jcop_submit_timeout
    raise KeyError(name)


def time_budget_warnings() -> list[str]:
    """Async-scan time budgets that don't fit inside WORKER_SCAN_TIME_LIMIT.

    A job runs the download, then every engine in parallel; dramatiq
    interrupts it past the limit, so an engine allowed to run longer than what
    the download leaves is cut off before it can answer. Checked against the
    engines of ``DEFAULT_SCANNERS``. Returns one message per offending engine
    (empty when everything fits); the worker logs them at boot."""
    limit = settings.worker_scan_time_limit
    download = settings.download_max_seconds
    engines = dict.fromkeys(n for names in category_map().values() for n in names)
    warnings = []
    for name in engines:
        if name not in _BUILDERS:
            continue  # validate_registry reports it
        budget = engine_time_budget(name)
        if download + budget > limit:
            warnings.append(
                f"DOWNLOAD_MAX_SECONDS ({download}s) plus the {name} timeout "
                f"({budget}s) exceeds WORKER_SCAN_TIME_LIMIT ({limit}s): a slow "
                f"{name} scan of a slowly downloaded file is interrupted and "
                "reported as scan_time_limit. Raise WORKER_SCAN_TIME_LIMIT or "
                "lower the others."
            )
    return warnings


def run_scanners(
    names: list[str], open_file, api_client: str = "", mode: str = metrics.SYNC
) -> ScanReport:
    """Run each named scanner **concurrently** and collect a :class:`ScanReport`.

    ``open_file`` is a callable returning a fresh readable file positioned at 0 —
    each scanner gets its own handle (so clamav and exav can stream in parallel).
    ``api_client`` is the calling service (JWT ``iss``) and ``mode`` the path the
    scan came through (``sync`` / ``async``), both recorded as metric labels.
    A scanner that fails transiently becomes an ``error`` result rather
    than aborting the others. Results keep ``names`` order.
    """

    def _one(name: str) -> ScannerResult:
        scanner = get_scanner(name)
        start = timeit.default_timer()
        score = location = None
        try:
            with contextlib.closing(open_file()) as fh:
                verdict = scanner.scan(fh)
            kind, reason = verdict.kind, verdict.reason
            score, location = verdict.score, verdict.location
        except ScannerError as exc:
            kind, reason = "error", str(exc)
        except Exception as exc:
            # A backend should only ever raise ScannerError; anything else is a
            # bug in it. Isolate it as an error result so one scanner can't 500
            # the request or abort its siblings running in parallel.
            logger.exception("scanner %r crashed", name)
            kind, reason = "error", f"internal error: {exc}"
        result = ScannerResult(
            scanner=name,
            category=scanner.category,
            kind=kind,
            reason=reason,
            score=score,
            location=location,
            time=timeit.default_timer() - start,
            scored=scanner.scored,
            advisory=name in advisory_scanners(),
        )
        metrics.record_scan(result, mode, api_client)
        return result

    if len(names) == 1:
        return ScanReport([_one(names[0])])
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        return ScanReport(list(pool.map(_one, names)))
