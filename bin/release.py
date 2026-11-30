#!/usr/bin/env python3
"""Release script for file-scanner, adapted from suitenumerique/messages.

``make release`` (this script, no arguments):

- checks the working tree is clean and on ``main``;
- asks for the release kind and version (suggests the next one);
- creates the ``release/X.Y.Z`` branch, moves the CHANGELOG ``[Unreleased]``
  entries under ``## [X.Y.Z] - <date>``, bumps the version in
  ``pyproject.toml``, ``src/version.py`` and ``uv.lock``, commits and pushes.

After the release PR is merged, the tag carries the CHANGELOG section as its
message::

    bin/release.py --notes X.Y.Z > /tmp/notes && git tag -s vX.Y.Z -F /tmp/notes

The ``vX.Y.Z`` tag is what publishes the image and the Helm chart.
"""

from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
from pathlib import Path
from typing import Literal

REPO_URL = "https://github.com/suitenumerique/file-scanner"
CHANGELOG = Path("CHANGELOG.md")
PYPROJECT = Path("pyproject.toml")
VERSION_PY = Path("src/version.py")

RELEASE_KINDS = {"p": "patch", "m": "minor", "mj": "major"}
ReleaseKind = Literal["p", "m", "mj"]
SEMVER_PATTERN = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
UNRELEASED_PATTERN = re.compile(
    r"## \[Unreleased\]\s*\n(.*?)(?=\n## \[|\n\[unreleased\]:|\Z)", re.DOTALL
)


def run(cmd: list[str], capture: bool = False) -> str:
    """Run a command (no shell), failing loudly; return its stdout if captured."""
    # Fixed argv lists built here, never a shell string.
    result = subprocess.run(cmd, check=True, capture_output=capture, text=True)  # noqa: S603
    return result.stdout.strip() if capture else ""


def check_git_status() -> str | None:
    """An error message if the tree is dirty or not on main, else None."""
    if run(["git", "status", "--porcelain"], capture=True):
        return "Working directory has uncommitted changes"
    branch = run(["git", "branch", "--show-current"], capture=True)
    if branch != "main":
        return f"Not on main branch (currently on '{branch}')"
    return None


def get_current_version() -> str | None:
    """The version in pyproject.toml."""
    match = re.search(r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text(), re.M)
    return match.group(1) if match else None


def get_latest_tag() -> str | None:
    """The most recent vX.Y.Z tag reachable from HEAD, without the v."""
    try:
        tag = run(
            ["git", "describe", "--tags", "--abbrev=0", "--match", "v*"],
            capture=True,
        )
    except subprocess.CalledProcessError:
        return None
    return tag.removeprefix("v")


def calculate_next_version(current: str, kind: ReleaseKind) -> str:
    """The next version for a release ``kind``."""
    match = SEMVER_PATTERN.match(current)
    if not match:
        raise ValueError(f"Current version '{current}' is not valid semver")
    major, minor, patch = map(int, match.groups())
    if kind == "mj":
        return f"{major + 1}.0.0"
    if kind == "m":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def unreleased_entries() -> str:
    """The body of the CHANGELOG ``[Unreleased]`` section."""
    match = UNRELEASED_PATTERN.search(CHANGELOG.read_text())
    return match.group(1).strip() if match else ""


def release_notes(version: str) -> str:
    """The CHANGELOG section of ``version`` as a tag message: ``vX.Y.Z``, a
    blank line, then the section with its ``###`` headings as plain lines."""
    content = CHANGELOG.read_text()
    match = re.search(
        rf"## \[{re.escape(version)}\][^\n]*\n(.*?)(?=\n## \[|\n\[unreleased\]:|\Z)",
        content,
        re.DOTALL,
    )
    if not match:
        raise SystemExit(f"No '## [{version}]' section in {CHANGELOG}")
    body = re.sub(r"^### ", "", match.group(1).strip(), flags=re.M)
    return f"v{version}\n\n{body}\n"


def update_changelog(version: str) -> None:
    """Open ``## [version] - <today>`` under ``[Unreleased]`` and add its
    comparison link at the bottom."""
    lines = CHANGELOG.read_text().splitlines(keepends=True)
    today = datetime.date.today()
    out = []
    for i, line in enumerate(lines):
        out.append(line)
        if line.startswith("## [Unreleased]"):
            out.append(f"\n## [{version}] - {today}\n")
        if line.startswith("[unreleased]:"):
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            last = re.match(r"\[(\d+\.\d+\.\d+)\]", nxt)
            out[-1] = f"[unreleased]: {REPO_URL}/compare/v{version}...main\n"
            if last:
                out.append(
                    f"[{version}]: {REPO_URL}/compare/v{last.group(1)}...v{version}\n"
                )
    CHANGELOG.write_text("".join(out))


def update_version_files(version: str) -> None:
    """Bump pyproject.toml and src/version.py, then refresh uv.lock."""
    PYPROJECT.write_text(
        re.sub(
            r'^(version\s*=\s*)"[^"]+"',
            rf'\g<1>"{version}"',
            PYPROJECT.read_text(),
            count=1,
            flags=re.M,
        )
    )
    VERSION_PY.write_text(
        re.sub(
            r'^__version__\s*=\s*"[^"]+"',
            f'__version__ = "{version}"',
            VERSION_PY.read_text(),
            flags=re.M,
        )
    )
    run(["uv", "lock"])


def create_release(version: str, kind: ReleaseKind, dry_run: bool) -> None:
    """Create, commit and (after confirmation) push the release branch."""
    branch = f"release/{version}"
    if dry_run:
        sys.stdout.write(
            f"\n[DRY-RUN] Would create {branch}, move [Unreleased] under "
            f"[{version}], bump the version files and push.\n\n"
            "[DRY-RUN] Entries that would be released:\n\n"
            f"{unreleased_entries()}\n"
        )
        return

    run(["git", "checkout", "-b", branch])
    run(["git", "pull", "--rebase", "origin", "main"])
    update_changelog(version)
    update_version_files(version)
    run(["git", "add", str(CHANGELOG), str(PYPROJECT), str(VERSION_PY), "uv.lock"])
    run(
        [
            "git",
            "commit",
            "-m",
            f"🔖({RELEASE_KINDS[kind]}) release version {version}\n\n"
            f"Update the version files and the changelog for the "
            f"{RELEASE_KINDS[kind]} release.",
        ]
    )

    answer = input(f"\nPush branch '{branch}' to origin? (y/n): ").strip().lower()
    if answer == "y":
        run(["git", "push", "origin", branch])
        sys.stdout.write("✅ Release branch pushed.\n")
    else:
        sys.stdout.write(f"⚠️  Not pushed. Push it with:  git push origin {branch}\n")
    sys.stdout.write(
        f"""
Next steps:
- Open the PR: {REPO_URL}/compare/{branch}
- Once merged, tag main with the changelog section as the message:
    git checkout main && git pull
    bin/release.py --notes {version} > /tmp/notes-{version}
    git tag -s v{version} -F /tmp/notes-{version}
    git push origin v{version}
  The tag publishes the image and the Helm chart.
"""
    )


def main() -> None:
    """Entry point."""
    parser = argparse.ArgumentParser(description="Create a file-scanner release")
    parser.add_argument("--version", "-v", help="Release version (X.Y.Z)")
    parser.add_argument("--kind", "-k", choices=RELEASE_KINDS, help="Release kind")
    parser.add_argument("--dry-run", "-n", action="store_true")
    parser.add_argument("--skip-checks", action="store_true", help="Skip git checks")
    parser.add_argument(
        "--notes", metavar="X.Y.Z", help="Print the tag message of a release and exit"
    )
    args = parser.parse_args()

    if args.notes:
        sys.stdout.write(release_notes(args.notes))
        return

    if not args.skip_checks and (error := check_git_status()):
        sys.exit(f"❌ {error}\nUse --skip-checks to bypass this check.")

    current = get_current_version()
    sys.stdout.write(f"Current version: {current}\n")
    latest = get_latest_tag()
    if latest and latest != current:
        sys.stdout.write(
            f"⚠️  pyproject.toml says {current} but the latest tag is v{latest}\n"
        )

    kind = args.kind
    while kind not in RELEASE_KINDS:
        kind = input("Release kind (p=patch, m=minor, mj=major): ").strip()

    version = args.version
    if not version and current:
        suggested = calculate_next_version(current, kind)
        version = input(f"Version [{suggested}]: ").strip() or suggested
    while not version or not SEMVER_PATTERN.match(version):
        if version:
            sys.stdout.write(f"❌ Invalid version '{version}' (expected X.Y.Z)\n")
        version = input("Release version (X.Y.Z): ").strip()

    if not unreleased_entries():
        sys.stdout.write("⚠️  The CHANGELOG [Unreleased] section is empty\n")
        if input("Continue anyway? (y/n): ").strip().lower() != "y":
            sys.exit(0)

    sys.stdout.write(f"\n📦 Preparing {RELEASE_KINDS[kind]} release v{version}\n")
    create_release(version, kind, args.dry_run)


if __name__ == "__main__":
    main()
