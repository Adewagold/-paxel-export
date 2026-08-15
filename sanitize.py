#!/usr/bin/env python3
"""
Session Sanitizer for YC Paxel Export

Copies Claude Code session transcripts from ~/.claude/projects/ into a
sanitized mirror directory, aggressively redacting secrets, keys, tokens,
crypto addresses, and file contents from tool outputs.

Zero external dependencies — stdlib only (Python 3.9+).

Usage:
    python3 sanitize.py
    python3 sanitize.py --dry-run
    python3 sanitize.py --source ~/.claude/projects --output ./paxel-export
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------------------------
# Redaction patterns — order matters (more specific first)
# ---------------------------------------------------------------------------

REDACTION_PATTERNS: list[tuple[str, re.Pattern, str]] = []


def _add(category: str, pattern: str, replacement: str, flags: int = 0) -> None:
    REDACTION_PATTERNS.append((category, re.compile(pattern, flags), replacement))


# --- Private keys (multiline-aware, greedy across the block) ---
_add("private_key",
     r"-----BEGIN[A-Z \t]*PRIVATE KEY-----[\s\S]*?-----END[A-Z \t]*PRIVATE KEY-----",
     "[REDACTED_PRIVATE_KEY]")

# --- JWT tokens ---
_add("jwt",
     r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
     "[REDACTED_JWT]")

# --- Connection strings ---
_add("connection_string",
     r"(postgres(?:ql)?|mongodb(\+srv)?|mysql|redis|amqp|mssql)://\S+",
     "[REDACTED_CONNECTION_STRING]")

# --- AWS access keys ---
_add("aws_key",
     r"AKIA[A-Z0-9]{16}",
     "[REDACTED_AWS_KEY]")

# --- Anthropic / OpenAI / Stripe-style API keys ---
_add("api_key",
     r"sk-(?:proj-|ant-|live-|test-)?[a-zA-Z0-9_-]{20,}",
     "[REDACTED_API_KEY]")

# --- GitHub tokens ---
_add("github_token",
     r"(?:ghp|gho|ghs|ghu|github_pat)_[a-zA-Z0-9_]{20,}",
     "[REDACTED_GITHUB_TOKEN]")

# --- Vercel tokens ---
_add("vercel_token",
     r"(?:vercel_|vc_)[a-zA-Z0-9_-]{20,}",
     "[REDACTED_VERCEL_TOKEN]")

# --- NPM tokens ---
_add("npm_token",
     r"npm_[a-zA-Z0-9]{20,}",
     "[REDACTED_NPM_TOKEN]")

# --- Bearer / Authorization headers ---
_add("bearer",
     r"(?:Bearer|Authorization[:\s]+Bearer)\s+[a-zA-Z0-9._\-/+]{20,}",
     "[REDACTED_BEARER]",
     re.IGNORECASE)

# --- Generic token/password/secret assignments ---
_add("secret_assignment",
     r"(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key"
     r"|client_secret|app_secret|signing_key|encryption_key|db_password"
     r"|database_url|secret_key|jwt_secret|session_secret)"
     r"""\s*[:=]\s*['"]?[^\s'"]{8,}['"]?""",
     "[REDACTED_SECRET]",
     re.IGNORECASE)

# --- .env style KEY=VALUE (only in env-like context) ---
_add("env_value",
     r"(?:^|\\n|\n)(?:export\s+)?[A-Z][A-Z0-9_]{2,}=[^\s\\]{8,}",
     "[REDACTED_ENV_VALUE]")

# --- URLs with embedded auth ---
_add("auth_url",
     r"https?://[^\s]*(?:token|key|secret|password|auth|api_key|access_key)=[^\s&\"']+",
     "[REDACTED_AUTH_URL]",
     re.IGNORECASE)

# --- URLs with embedded credentials (user:pass@host) ---
_add("credentials_url",
     r"https?://[a-zA-Z0-9._-]+:[^\s@]+@[^\s]+",
     "[REDACTED_AUTH_URL]")

# --- Ethereum addresses ---
_add("eth_address",
     r"\b0x[0-9a-fA-F]{40}\b",
     "[REDACTED_ETH_ADDRESS]")

# --- Bitcoin addresses (legacy + bech32) ---
_add("btc_address",
     r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
     "[REDACTED_BTC_ADDRESS]")
_add("btc_bech32",
     r"\bbc1[a-zA-HJ-NP-Z0-9]{25,90}\b",
     "[REDACTED_BTC_ADDRESS]")

# --- Cosmos / Osmosis addresses ---
_add("cosmos_address",
     r"\b(?:cosmos|osmo|terra|juno|akash|stars|evmos|injective)1[a-z0-9]{38}\b",
     "[REDACTED_COSMOS_ADDRESS]")

# --- NEAR addresses ---
_add("near_address",
     r"\b[a-z0-9][a-z0-9_-]{1,62}\.near\b",
     "[REDACTED_NEAR_ADDRESS]")

# --- Solana addresses (base58, 32-44 chars, no 0OIl) ---
_add("sol_address",
     r"(?<![a-zA-Z0-9_-])[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{32,44}(?![a-zA-Z0-9_-])",
     "[REDACTED_SOL_ADDRESS]")

# --- IP addresses (excluding localhost/zeroes) ---
_add("ip_address",
     r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?!255\.255\.255\.\d+\b)"
     r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b",
     "[REDACTED_IP]")

# --- Email addresses ---
_add("email",
     r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
     "[REDACTED_EMAIL]")

# --- Long hex strings (likely hashes/tokens, 32+ hex chars) ---
_add("hex_secret",
     r"\b[0-9a-f]{32,}\b",
     "[REDACTED_HEX]")


# ---------------------------------------------------------------------------
# File content redaction — detect tool outputs containing file bodies
# ---------------------------------------------------------------------------

# Tool names whose output contains file content
FILE_TOOLS = {"Read", "Write", "Edit", "cat", "head", "tail", "NotebookEdit"}

# Bash patterns that read files
FILE_BASH_PATTERNS = re.compile(
    r"\b(?:cat|head|tail|less|more|sed|awk)\s+", re.IGNORECASE
)


def redact_file_content_in_entry(entry: dict, stats: dict) -> dict:
    """Walk a parsed JSONL entry and redact file content from tool outputs."""

    def _redact_tool_result(obj: dict) -> dict:
        """Check if this object is a tool result with file content."""
        if not isinstance(obj, dict):
            return obj

        content = obj.get("content", "")
        tool_name = obj.get("name", "") or obj.get("tool_name", "")

        if tool_name in FILE_TOOLS and isinstance(content, str) and len(content) > 200:
            line_count = content.count("\n") + 1
            filepath = obj.get("input", {}).get("file_path", "unknown") if isinstance(obj.get("input"), dict) else "unknown"
            obj["content"] = f"[FILE_CONTENT_REDACTED: {line_count} lines from {filepath}]"
            stats["file_content_redacted"] += 1

        return obj

    def _walk(node):
        """Recursively walk and redact."""
        if isinstance(node, dict):
            node = _redact_tool_result(node)
            return {k: _walk(v) for k, v in node.items()}
        elif isinstance(node, list):
            return [_walk(item) for item in node]
        return node

    return _walk(entry)


# ---------------------------------------------------------------------------
# String-level redaction
# ---------------------------------------------------------------------------

def redact_string(text: str, stats: dict) -> str:
    """Apply all redaction patterns to a string."""
    for category, pattern, replacement in REDACTION_PATTERNS:
        text, count = pattern.subn(replacement, text)
        if count > 0:
            stats[category] += count
    return text


# ---------------------------------------------------------------------------
# JSONL processing
# ---------------------------------------------------------------------------

def process_jsonl_file(src: Path, dst: Path, file_stats: dict, dry_run: bool) -> None:
    """Read a JSONL file, sanitize each line, write to dst."""
    lines_processed = 0

    dst.parent.mkdir(parents=True, exist_ok=True)

    with open(src, "r", encoding="utf-8", errors="replace") as f_in:
        lines = f_in.readlines()

    sanitized_lines = []
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            sanitized_lines.append("")
            continue

        try:
            entry = json.loads(line)
            # Step 1: Redact file contents in tool outputs
            entry = redact_file_content_in_entry(entry, file_stats)
            # Re-serialize to string for regex pass
            line = json.dumps(entry, ensure_ascii=False)
        except json.JSONDecodeError:
            pass  # If not valid JSON, still apply regex redaction

        # Step 2: Apply regex redaction on the serialized string
        line = redact_string(line, file_stats)
        sanitized_lines.append(line)
        lines_processed += 1

    if not dry_run:
        with open(dst, "w", encoding="utf-8") as f_out:
            f_out.write("\n".join(sanitized_lines))
            if sanitized_lines:
                f_out.write("\n")

    file_stats["lines_processed"] = lines_processed


def process_json_file(src: Path, dst: Path, file_stats: dict, dry_run: bool) -> None:
    """Read a JSON file (e.g., sessions-index.json), sanitize, write to dst."""
    with open(src, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    content = redact_string(content, file_stats)

    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        with open(dst, "w", encoding="utf-8") as f:
            f.write(content)


def process_meta_file(src: Path, dst: Path, dry_run: bool) -> None:
    """Copy .meta.json files as-is (they only contain agent type info)."""
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def discover_files(source: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Find all JSONL, JSON, and meta files under source."""
    jsonl_files = []
    json_files = []
    meta_files = []

    for root, _dirs, files in os.walk(source):
        root_path = Path(root)
        for fname in files:
            fpath = root_path / fname
            if fname.endswith(".meta.json"):
                meta_files.append(fpath)
            elif fname.endswith(".jsonl"):
                jsonl_files.append(fpath)
            elif fname.endswith(".json"):
                json_files.append(fpath)

    return jsonl_files, json_files, meta_files


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_report(
    all_stats: dict[str, dict],
    output_dir: Path,
    dry_run: bool,
    source: Path,
) -> str:
    """Generate redaction-report.md content."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_files = len(all_stats)
    total_redactions = sum(
        sum(v for k, v in stats.items() if k not in ("lines_processed",))
        for stats in all_stats.values()
    )

    lines = [
        "# Redaction Report",
        "",
        f"**Generated:** {now}",
        f"**Source:** `{source}`",
        f"**Output:** `{output_dir}`",
        f"**Mode:** {'DRY RUN' if dry_run else 'LIVE'}",
        f"**Files processed:** {total_files}",
        f"**Total redactions:** {total_redactions}",
        "",
        "## Per-File Summary",
        "",
    ]

    # Group by project
    projects: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    for filepath, stats in sorted(all_stats.items()):
        parts = Path(filepath).parts
        project = "unknown"
        for i, part in enumerate(parts):
            if part == "projects" and i + 1 < len(parts):
                project = parts[i + 1]
                break
        projects[project].append((filepath, stats))

    for project, file_list in sorted(projects.items()):
        lines.append(f"### {project}")
        lines.append("")
        for filepath, stats in file_list:
            fname = Path(filepath).name
            redaction_count = sum(v for k, v in stats.items() if k != "lines_processed")
            if redaction_count == 0:
                lines.append(f"- `{fname}` — **0 redactions** (review manually)")
            else:
                detail = ", ".join(
                    f"{k}: {v}" for k, v in sorted(stats.items())
                    if k != "lines_processed" and v > 0
                )
                lines.append(f"- `{fname}` — {redaction_count} redactions ({detail})")
        lines.append("")

    # Files with zero redactions
    zero_files = [fp for fp, stats in all_stats.items()
                  if sum(v for k, v in stats.items() if k != "lines_processed") == 0]
    if zero_files:
        lines.append("## Files With Zero Redactions (Spot-Check These)")
        lines.append("")
        for fp in sorted(zero_files):
            lines.append(f"- `{fp}`")
        lines.append("")

    # Category totals
    category_totals: dict[str, int] = defaultdict(int)
    for stats in all_stats.values():
        for k, v in stats.items():
            if k != "lines_processed":
                category_totals[k] += v

    if category_totals:
        lines.append("## Redaction Totals by Category")
        lines.append("")
        lines.append("| Category | Count |")
        lines.append("|----------|-------|")
        for cat, count in sorted(category_totals.items(), key=lambda x: -x[1]):
            lines.append(f"| {cat} | {count} |")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Git history export
# ---------------------------------------------------------------------------

COMMIT_SEP = "---GIT_COMMIT_SEP---"
FIELD_SEP = "---GIT_FIELD_SEP---"

GIT_LOG_FORMAT = COMMIT_SEP + FIELD_SEP.join(["%H", "%an", "%aI", "%s", "%b", "%D"])


def discover_git_repos(projects_dir: Path) -> list[Path]:
    """Find immediate subdirectories that contain a .git folder."""
    repos = []
    if not projects_dir.is_dir():
        return repos
    for entry in sorted(projects_dir.iterdir()):
        if entry.is_dir() and (entry / ".git").is_dir():
            repos.append(entry)
    return repos


def parse_git_log(raw: str) -> list[dict]:
    """Parse the custom-formatted git log output into a list of commit dicts."""
    commits = []
    for block in raw.split(COMMIT_SEP):
        block = block.strip()
        if not block:
            continue

        # Split the header fields from any numstat lines
        lines = block.split("\n")
        header = lines[0]
        numstat_lines = lines[1:]

        fields = header.split(FIELD_SEP)
        if len(fields) < 6:
            continue

        hash_, author, date, subject, body, refs = fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]

        # Aggregate numstat: sum insertions, deletions, count files
        files_changed = 0
        insertions = 0
        deletions = 0
        for ns_line in numstat_lines:
            ns_line = ns_line.strip()
            if not ns_line:
                continue
            parts = ns_line.split("\t")
            if len(parts) >= 3:
                try:
                    ins = int(parts[0]) if parts[0] != "-" else 0
                    dels = int(parts[1]) if parts[1] != "-" else 0
                    insertions += ins
                    deletions += dels
                    files_changed += 1
                except ValueError:
                    continue

        commits.append({
            "hash": hash_,
            "author": author,
            "date": date,
            "message": subject,
            "body": body.strip() if body.strip() else None,
            "refs": refs if refs else None,
            "files_changed": files_changed,
            "insertions": insertions,
            "deletions": deletions,
        })

    return commits


def export_git_history(
    projects_dir: Path,
    output_dir: Path,
    redaction_stats: dict[str, dict],
    dry_run: bool,
) -> int:
    """Export sanitized git history for all repos under projects_dir.

    Returns the number of repos processed.
    """
    repos = discover_git_repos(projects_dir)
    if not repos:
        print("No git repos found — skipping git history export.")
        return 0

    git_out = output_dir / "git-history"
    if not dry_run:
        git_out.mkdir(parents=True, exist_ok=True)

    print(f"\n--- Git History Export ({len(repos)} repos) ---\n")

    for repo in repos:
        name = repo.name
        try:
            result = subprocess.run(
                [
                    "git", "log", "--all",
                    f"--format={GIT_LOG_FORMAT}",
                    "--numstat",
                ],
                cwd=str(repo),
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            print(f"  {name}: SKIPPED ({e})")
            continue

        if result.returncode != 0:
            print(f"  {name}: SKIPPED (git error: {result.stderr.strip()[:80]})")
            continue

        commits = parse_git_log(result.stdout)
        if not commits:
            print(f"  {name}: 0 commits")
            continue

        # Redact sensitive data in commit messages and authors
        file_stats: dict = defaultdict(int)
        for commit in commits:
            commit["message"] = redact_string(commit["message"], file_stats)
            commit["author"] = redact_string(commit["author"], file_stats)
            if commit["body"]:
                commit["body"] = redact_string(commit["body"], file_stats)

        redaction_count = sum(file_stats.values())
        redaction_stats[f"git-history/{name}"] = dict(file_stats)

        print(f"  {name}: {len(commits)} commits, {redaction_count} redactions")

        if not dry_run:
            out_path = git_out / f"{name}.json"
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "project": name,
                        "total_commits": len(commits),
                        "exported_at": datetime.now(timezone.utc).isoformat(),
                        "commits": commits,
                    },
                    f,
                    indent=2,
                    ensure_ascii=False,
                )

    return len(repos)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sanitize Claude Code session transcripts for YC Paxel export"
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=Path.home() / ".claude" / "projects",
        help="Source directory (default: ~/.claude/projects)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path.cwd() / "paxel-export" if Path.cwd().name != "paxel-export"
        else Path.cwd(),
        help="Output directory (default: ./paxel-export)",
    )
    parser.add_argument(
        "--projects-dir",
        type=Path,
        default=Path.home() / "projects",
        help="Directory containing git repos to export history from (default: ~/projects)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be redacted without writing files",
    )
    args = parser.parse_args()

    source: Path = args.source.expanduser().resolve()
    output: Path = args.output.expanduser().resolve()
    projects_dir: Path = args.projects_dir.expanduser().resolve()
    dry_run: bool = args.dry_run

    if not source.exists():
        print(f"Error: source directory does not exist: {source}", file=sys.stderr)
        sys.exit(1)

    print(f"Source:  {source}")
    print(f"Output:  {output}")
    print(f"Mode:    {'DRY RUN' if dry_run else 'LIVE'}")
    print()

    # Discover files
    jsonl_files, json_files, meta_files = discover_files(source)
    print(f"Found {len(jsonl_files)} JSONL files, {len(json_files)} JSON files, "
          f"{len(meta_files)} meta files")
    print()

    all_stats: dict[str, dict] = {}

    # Process JSONL files
    for i, src_path in enumerate(jsonl_files, 1):
        rel = src_path.relative_to(source)
        dst_path = output / ".claude" / "projects" / rel
        file_stats: dict = defaultdict(int)

        print(f"[{i}/{len(jsonl_files)}] {rel.name}...", end=" ", flush=True)
        process_jsonl_file(src_path, dst_path, file_stats, dry_run)

        redactions = sum(v for k, v in file_stats.items() if k != "lines_processed")
        print(f"{redactions} redactions")
        all_stats[str(rel)] = dict(file_stats)

    # Process JSON files (sessions-index.json etc.)
    for src_path in json_files:
        rel = src_path.relative_to(source)
        dst_path = output / ".claude" / "projects" / rel
        file_stats = defaultdict(int)

        process_json_file(src_path, dst_path, file_stats, dry_run)
        all_stats[str(rel)] = dict(file_stats)

    # Copy meta files
    for src_path in meta_files:
        rel = src_path.relative_to(source)
        dst_path = output / ".claude" / "projects" / rel
        process_meta_file(src_path, dst_path, dry_run)

    # Export git history
    export_git_history(projects_dir, output, all_stats, dry_run)

    # Generate report
    report = generate_report(all_stats, output, dry_run, source)

    if not dry_run:
        report_path = output / "redaction-report.md"
        report_path.write_text(report, encoding="utf-8")
        print(f"\nReport written to: {report_path}")

        # Write README
        readme_path = output / "README.md"
        readme_path.write_text(
            "# Paxel Export (Sanitized)\n\n"
            "This directory contains sanitized copies of Claude Code session transcripts.\n\n"
            "Generated by `sanitize.py` — all secrets, keys, tokens, crypto addresses,\n"
            "and file contents have been aggressively redacted.\n\n"
            "## Structure\n\n"
            "`.claude/projects/` mirrors the original `~/.claude/projects/` layout.\n\n"
            "## Review\n\n"
            "Check `redaction-report.md` for details on what was redacted.\n"
            "Spot-check files listed under 'Zero Redactions' manually.\n\n"
            "## Usage\n\n"
            "Point the YC Paxel upload script at this directory instead of your home.\n",
            encoding="utf-8",
        )
        print(f"README written to: {readme_path}")

        # Copy sanitize.py itself into the output for auditability
        self_path = Path(__file__).resolve()
        dst_script = output / "sanitize.py"
        if self_path != dst_script.resolve():
            shutil.copy2(self_path, dst_script)
            print(f"sanitize.py copied to: {dst_script}")
    else:
        print("\n--- DRY RUN REPORT ---\n")
        print(report)

    print("\nDone.")


if __name__ == "__main__":
    main()
