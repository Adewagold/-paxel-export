# Paxel Export Sanitizer

Sanitizes Claude Code session transcripts and exports git history metadata
for YC's Paxel upload — so you can demonstrate engineering velocity without
exposing source code, secrets, or sensitive data.

## What It Does

`sanitize.py` performs two jobs:

1. **Session transcript sanitization** — Copies `~/.claude/projects/` into a
   clean mirror, aggressively redacting secrets, API keys, tokens, crypto
   addresses, connection strings, and file contents from tool outputs.

2. **Git history export** — Extracts commit metadata (timestamps, messages,
   branch refs, insertion/deletion counts) from your project repos. No source
   code, no diffs, no filenames — just proof-of-work metrics.

## What Gets Redacted

| Category | Examples |
|----------|----------|
| Private keys | PEM blocks, SSH keys |
| API keys | Anthropic, OpenAI, Stripe, GitHub, Vercel, NPM |
| Tokens | JWT, Bearer, session tokens |
| Connection strings | Postgres, MongoDB, Redis, AMQP |
| Credentials | Passwords, secrets in env vars, `.env` values |
| Crypto addresses | Ethereum, Bitcoin, Solana, Cosmos, NEAR |
| PII | Email addresses, IP addresses |
| File contents | Tool outputs from Read, Write, Edit, cat, etc. |

## Requirements

- Python 3.9+ (stdlib only, no dependencies)
- Git (for history export)

## Usage

### Basic run (defaults)

```bash
python3 sanitize.py
```

Reads sessions from `~/.claude/projects/`, discovers git repos in `~/projects/`,
and writes sanitized output to the current directory.

### Dry run (preview without writing)

```bash
python3 sanitize.py --dry-run
```

Shows what would be redacted and how many commits would be exported, without
creating any files. Use this to verify before a real run.

### Custom source and output directories

```bash
python3 sanitize.py \
  --source ~/.claude/projects \
  --output ~/Desktop/paxel-clean \
  --projects-dir ~/projects
```

### Different projects directory

If your repos live somewhere other than `~/projects/`:

```bash
python3 sanitize.py --projects-dir ~/code
```

### Session transcripts only (no git history)

If you don't have git repos or only want transcripts, the git history step
will simply report "No git repos found" and skip. No flag needed.

## Output Structure

```
paxel-export/
  .claude/projects/          # Sanitized session transcripts (mirrored layout)
  git-history/               # One JSON per repo
    my-project.json
    another-repo.json
  redaction-report.md        # Per-file redaction summary
  sanitize.py                # Copy of the sanitizer (for auditability)
  README.md
```

### Git history JSON format

Each `git-history/{project}.json` contains:

```json
{
  "project": "my-project",
  "total_commits": 42,
  "exported_at": "2026-08-11T22:39:13+00:00",
  "commits": [
    {
      "hash": "14140086fa41357d...",
      "author": "Your Name",
      "date": "2026-05-04T09:37:05-04:00",
      "message": "feat: add authentication middleware",
      "body": null,
      "refs": "HEAD -> main, origin/main",
      "files_changed": 4,
      "insertions": 120,
      "deletions": 30
    }
  ]
}
```

**Exposed:** commit hashes, timestamps, messages, branch/tag names, aggregate
file change counts. **Hidden:** file contents, diffs, filenames, directory
structure, blob objects.

## Running Paxel Upload on Sanitized Output

After sanitizing, point the Paxel upload script at the export directory instead
of your home directory:

```bash
# 1. Generate the sanitized export
python3 sanitize.py --output ~/paxel-clean

# 2. Run the Paxel upload against the clean directory
#    The upload script mounts your home for session discovery —
#    symlink the sanitized .claude directory so it picks up the clean version
ln -sfn ~/paxel-clean/.claude ~/.paxel-export-claude

# 3. Run the upload with the sanitized sessions
HOME=~/paxel-clean bash upload.sh
```

Or if you prefer to keep it simple:

```bash
# Generate directly into a temp directory and upload
python3 sanitize.py --output /tmp/paxel-export
HOME=/tmp/paxel-export bash upload.sh --since 2m
```

The upload script will find the sanitized transcripts in `.claude/projects/`
and the git history in `git-history/` within the export directory.

## Reviewing Before Upload

Always review before uploading to YC:

```bash
# 1. Dry run to see redaction counts
python3 sanitize.py --dry-run

# 2. Check the redaction report
cat redaction-report.md

# 3. Spot-check files with zero redactions (listed in the report)
#    These might contain data the patterns didn't catch

# 4. Inspect a git history file for leaked info
python3 -c "
import json
with open('git-history/my-project.json') as f:
    data = json.load(f)
for c in data['commits'][:5]:
    print(f\"{c['date']} | {c['message']}\")
"
```

## CLI Reference

```
python3 sanitize.py [OPTIONS]

Options:
  --source PATH        Claude sessions directory (default: ~/.claude/projects)
  --output PATH        Output directory (default: ./paxel-export or current dir)
  --projects-dir PATH  Git repos directory (default: ~/projects)
  --dry-run            Preview redactions without writing files
```
