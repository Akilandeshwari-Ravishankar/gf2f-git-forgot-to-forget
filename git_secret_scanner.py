#!/usr/bin/env python3
"""
Scan a local Git repository for recoverable secrets across reachable,
reflog-referenced, and unreachable (dangling) Git objects.

Supports:
- Named detectors for AWS keys, GitHub, Slack, Hugging Face, OpenAI and Azure
  credentials, and private keys
- Secrets are redacted in the output by default (--reveal to print them)
- Optional JSON-defined custom regex rules (--rules)
- Optional Shannon entropy detection for generic high-randomness tokens (--entropy)

Outputs machine-parsable JSON to stdout.
"""

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


# Core named detectors required by the exercise
DEFAULT_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9_]{59})\b"
    ),
    "private_key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
    # AWS secret keys are 40 base64 chars: only trusted next to an AWS-style name
    "aws_secret_access_key": re.compile(
        r"(?i)aws_?secret_?(?:access_?)?key[\"'\s:=]+(?P<secret>[A-Za-z0-9/+=]{40})\b"
    ),
    "slack_token": re.compile(r"\b(?:xox[abposr]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})"),
    "huggingface_token": re.compile(r"\bhf_[A-Za-z0-9]{34}\b"),
    # sk-proj- / sk-svcacct- / sk-admin- (current) and legacy sk-<48 chars>
    "openai_api_key": re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
    # Entra ID client secret: 3 chars + digit + "Q~" + 31-34 chars
    "azure_entra_client_secret": re.compile(
        r"(?<![A-Za-z0-9_~.-])(?P<secret>[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])"
    ),
    "azure_storage_account_key": re.compile(
        r"(?i)AccountKey\s*=\s*(?P<secret>[A-Za-z0-9+/]{86}==)"
    ),
}

# Candidate token extractor for Shannon entropy analysis.
# Upper bound is generous so long keys (e.g. OpenAI project keys) are never split in two.
ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,512}")

# Common assignment/credential keywords that boost confidence for generic entropy hits
# CREDENTIAL_CONTEXT_RE = re.compile(
#     r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|auth|bearer|credential)s?\b"
# )

CREDENTIAL_CONTEXT_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9])(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|auth|bearer|credential)s?(?:[^A-Za-z0-9]|$)"
)

# Obvious dummy/placeholder markers to filter out noise
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|sample|dummy|fake|test|changeme|placeholder|redacted|xxx+|12345|abcdef)"
)


def fingerprint(value: str) -> str:
    """Short SHA-256 prefix: lets you dedupe/compare secrets without printing them."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def _mask(value: str) -> str:
    if len(value) <= 12:
        return "*" * len(value)
    return f"{value[:4]}...{value[-2:]}"


def redact(value: str) -> str:
    """Show only the first 4 and last 2 characters plus the length.

    For 'NAME=value' candidates the name stays readable and only the value is masked.
    PEM headers contain no secret material and are returned unchanged.
    """
    if value.startswith("-----BEGIN"):
        return value
    if "=" in value:
        name, _, rest = value.partition("=")
        if rest:
            return f"{name}={_mask(rest)} ({len(rest)} chars)"
    return f"{_mask(value)} ({len(value)} chars)"


def _match_fields(value: str, reveal: bool) -> dict[str, str]:
    """Output fields for a matched secret: redacted by default, plus a stable fingerprint."""
    return {
        "match": value if reveal else redact(value),
        "fingerprint": fingerprint(value),
    }


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy H(S) in bits per character for string S."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def load_custom_rules(rules_path: Path | None) -> dict[str, re.Pattern[str]]:
    """
    Load additional regex rules from a JSON file.
    Expected format:
    [
      {"name": "slack_token", "pattern": "xox[baprs]-[0-9A-Za-z-]{10,48}"}
    ]
    """
    if rules_path is None:
        return {}

    data = json.loads(rules_path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Rules JSON must be a list of rule objects.")

    custom: dict[str, re.Pattern[str]] = {}
    for entry in data:
        if not isinstance(entry, dict) or "name" not in entry or "pattern" not in entry:
            raise ValueError("Each rule must contain 'name' and 'pattern' strings.")
        name = str(entry["name"]).strip()
        pattern = str(entry["pattern"])
        if not name:
            raise ValueError("Rule 'name' cannot be empty.")
        custom[name] = re.compile(pattern)

    return custom


def run_git(repo_path: Path, args: list[str], check: bool = True) -> str:
    """Run a Git command inside repo_path and return stdout as UTF-8 text."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Git command failed ({' '.join(args)}): {proc.stderr.strip()}"
        )
    return proc.stdout


def get_fsck_unreachable(repo_path: Path) -> tuple[set[str], set[str]]:
    """Find unreachable commits and blobs not pointed to by active refs."""
    unreachable_commits: set[str] = set()
    unreachable_blobs: set[str] = set()

    out = run_git(repo_path, ["fsck", "--unreachable", "--no-progress"], check=False)
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0] == "unreachable":
            obj_type, sha = parts[1], parts[2]
            if obj_type == "commit":
                unreachable_commits.add(sha)
            elif obj_type == "blob":
                unreachable_blobs.add(sha)

    return unreachable_commits, unreachable_blobs


def get_all_commit_hashes(repo_path: Path, unreachable_commits: set[str]) -> list[str]:
    """Collect reachable commits, reflog commits, and unreachable commits."""
    commits: list[str] = []
    seen: set[str] = set()

    rev_list_out = run_git(repo_path, ["rev-list", "--all", "--reflog"], check=False)
    for line in rev_list_out.splitlines():
        sha = line.strip()
        if sha and sha not in seen:
            seen.add(sha)
            commits.append(sha)

    for sha in sorted(unreachable_commits):
        if sha not in seen:
            seen.add(sha)
            commits.append(sha)

    return commits


def get_commit_metadata(repo_path: Path, commit_sha: str) -> dict[str, str | None]:
    """Retrieve author and ISO-8601 author date for a commit."""
    fmt = "%an%x00%ae%x00%aI"
    raw = run_git(
        repo_path, ["show", "-s", f"--format={fmt}", commit_sha], check=False
    ).strip()
    if not raw:
        return {"author": None, "date": None}

    parts = raw.split("\x00")
    name = parts[0] if len(parts) > 0 and parts[0] else None
    email = parts[1] if len(parts) > 1 and parts[1] else None
    date = parts[2] if len(parts) > 2 and parts[2] else None
    author = f"{name} <{email}>" if name and email else (name or email)
    return {"author": author, "date": date}


def map_blobs_to_commits(
    repo_path: Path, commit_shas: list[str]
) -> dict[str, list[dict[str, Any]]]:
    """Map blob SHAs to commit metadata and file paths across commit trees."""
    blob_locations: dict[str, list[dict[str, Any]]] = {}

    for commit_sha in commit_shas:
        meta = get_commit_metadata(repo_path, commit_sha)
        tree_out = run_git(repo_path, ["ls-tree", "-r", commit_sha], check=False)
        for line in tree_out.splitlines():
            if "\t" not in line:
                continue
            meta_part, file_path = line.split("\t", 1)
            fields = meta_part.split()
            if len(fields) >= 3 and fields[1] == "blob":
                blob_sha = fields[2]
                blob_locations.setdefault(blob_sha, []).append(
                    {
                        "commit": commit_sha,
                        "path": file_path,
                        "author": meta["author"],
                        "date": meta["date"],
                    }
                )

    return blob_locations


def get_all_blob_shas(repo_path: Path, unreachable_blobs: set[str]) -> list[str]:
    """Collect all known blob SHAs from refs, reflogs, and unreachable objects."""
    blobs: list[str] = []
    seen: set[str] = set()

    obj_list = run_git(
        repo_path, ["rev-list", "--objects", "--all", "--reflog"], check=False
    )
    candidate_shas = [
        line.strip().split(maxsplit=1)[0]
        for line in obj_list.splitlines()
        if line.strip()
    ]

    if candidate_shas:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_path),
                "cat-file",
                "--batch-check=%(objecttype) %(objectname)",
            ],
            input="\n".join(candidate_shas) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0] == "blob":
                sha = parts[1]
                if sha not in seen:
                    seen.add(sha)
                    blobs.append(sha)

    for sha in sorted(unreachable_blobs):
        if sha not in seen:
            seen.add(sha)
            blobs.append(sha)

    return blobs


def read_blob_text(repo_path: Path, blob_sha: str) -> str | None:
    """Read text content of a blob; skip binary blobs containing NUL bytes."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "cat-file", "blob", blob_sha],
        capture_output=True,
    )
    if proc.returncode != 0 or b"\x00" in proc.stdout:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def find_line_matches(
    line: str,
    patterns: dict[str, re.Pattern[str]],
    enable_entropy: bool,
    entropy_threshold: float,
    require_context_for_entropy: bool,
) -> list[dict[str, Any]]:
    """Find named/custom regex hits and optional high-entropy generic candidates on a line."""
    matches: list[dict[str, Any]] = []
    matched_spans: list[tuple[int, int]] = []

    # 1. Named + custom regex detectors
    for secret_type, pattern in patterns.items():
        for m in pattern.finditer(line):
            start, end = m.span()
            matched_spans.append((start, end))
            # Patterns with a named group "secret" report only the secret itself,
            # not the surrounding variable name.
            value = m.group("secret") if "secret" in pattern.groupindex else m.group(0)
            matches.append(
                {
                    "type": secret_type,
                    "match": value,
                    "detector": "regex",
                    "entropy": None,
                    "start": start,
                    "end": end,
                }
            )

    # 2. Optional Shannon entropy detector for generic high-randomness strings
    if enable_entropy:
        has_context = bool(CREDENTIAL_CONTEXT_RE.search(line))
        if not require_context_for_entropy or has_context:
            for m in ENTROPY_CANDIDATE_RE.finditer(line):
                start, end = m.span()
                candidate = m.group(0)

                # Avoid duplicating a span already matched by a named/custom regex
                if any(
                    not (end <= r_start or start >= r_end)
                    for r_start, r_end in matched_spans
                ):
                    continue

                if PLACEHOLDER_RE.search(candidate):
                    continue

                ent = round(shannon_entropy(candidate), 3)
                if ent >= entropy_threshold:
                    matches.append(
                        {
                            "type": "high_entropy_secret",
                            "match": candidate,
                            "detector": "shannon_entropy",
                            "entropy": ent,
                            "start": start,
                            "end": end,
                        }
                    )

    return matches


def scan_repository(
    repo_path: Path,
    patterns: dict[str, re.Pattern[str]],
    enable_entropy: bool = False,
    entropy_threshold: float = 4.5,
    require_context_for_entropy: bool = True,
    reveal: bool = False,
) -> list[dict[str, Any]]:
    """Scan all reachable and unreachable Git objects and return findings.

    Secrets are redacted in the output unless reveal=True.
    """
    unreachable_commits, unreachable_blobs = get_fsck_unreachable(repo_path)
    commit_shas = get_all_commit_hashes(repo_path, unreachable_commits)
    blob_to_commits = map_blobs_to_commits(repo_path, commit_shas)
    blob_shas = get_all_blob_shas(repo_path, unreachable_blobs)

    findings: list[dict[str, Any]] = []

    for blob_sha in blob_shas:
        content = read_blob_text(repo_path, blob_sha)
        if content is None:
            continue

        for line_idx, line in enumerate(content.splitlines(), start=1):
            line_hits = find_line_matches(
                line=line,
                patterns=patterns,
                enable_entropy=enable_entropy,
                entropy_threshold=entropy_threshold,
                require_context_for_entropy=require_context_for_entropy,
            )
            if not line_hits:
                continue

            locations = blob_to_commits.get(blob_sha)
            for hit in line_hits:
                if locations:
                    for loc in locations:
                        findings.append(
                            {
                                "type": hit["type"],
                                "detector": hit["detector"],
                                "entropy": hit["entropy"],
                                **_match_fields(hit["match"], reveal),
                                "location": {
                                    "blob": blob_sha,
                                    "commit": loc["commit"],
                                    "file_path": loc["path"],
                                    "line": line_idx,
                                },
                                "author": loc["author"],
                                "date": loc["date"],
                            }
                        )
                else:
                    findings.append(
                        {
                            "type": hit["type"],
                            "detector": hit["detector"],
                            "entropy": hit["entropy"],
                            **_match_fields(hit["match"], reveal),
                            "location": {
                                "blob": blob_sha,
                                "commit": None,
                                "file_path": None,
                                "line": line_idx,
                            },
                            "author": None,
                            "date": None,
                        }
                    )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan a local Git repository for recoverable secrets and output JSON."
    )
    parser.add_argument("repo_path", help="Path to the local Git repository")
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Optional JSON file containing additional regex rules",
    )
    parser.add_argument(
        "--entropy",
        action="store_true",
        help="Enable Shannon entropy detection for generic high-randomness tokens",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=4.5,
        help="Minimum Shannon entropy (bits/char) to flag a candidate (default: 4.5)",
    )
    parser.add_argument(
        "--no-context-filter",
        action="store_true",
        help="Flag high-entropy strings even without credential keywords on the line",
    )
    parser.add_argument(
        "--reveal",
        action="store_true",
        help="Print full secret values (default: redacted). Use only on fake or your own secrets.",
    )
    args = parser.parse_args()

    repo_path = Path(args.repo_path).resolve()
    if not (repo_path / ".git").exists():
        print(
            json.dumps({"error": f"Not a Git repository (missing .git): {repo_path}"}),
            file=sys.stderr,
        )
        return 1

    try:
        patterns = dict(DEFAULT_PATTERNS)
        patterns.update(load_custom_rules(args.rules))
        findings = scan_repository(
            repo_path=repo_path,
            patterns=patterns,
            enable_entropy=args.entropy,
            entropy_threshold=args.entropy_threshold,
            require_context_for_entropy=not args.no_context_filter,
            reveal=args.reveal,
        )
    except (RuntimeError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "repository": str(repo_path),
                "entropy_enabled": args.entropy,
                "entropy_threshold": args.entropy_threshold if args.entropy else None,
                "findings_count": len(findings),
                "findings": findings,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())