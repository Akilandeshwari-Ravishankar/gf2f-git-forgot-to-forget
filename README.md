# Git Secret Scanner (`git_secret_scanner.py`)

A command-line secret scanner for local Git repositories that searches reachable commits, reflog entries, and unreachable (`fsck`) objects for leaked credentials, outputting machine-readable JSON to `stdout`.

## Features

- **Full Git object coverage:** Inspects blobs referenced by active refs and reflogs (`git rev-list --all --reflog`, `git rev-list --objects --all --reflog`) as well as unreachable commits and blobs (`git fsck --unreachable --no-progress`), skipping binary blobs that contain NUL bytes.
- **Built-in secret detectors:** Regex rules for `aws_access_key_id`, `aws_secret_access_key`, `github_token` (classic and fine-grained), `slack_token`, `huggingface_token`, `openai_api_key`, `azure_entra_client_secret`, `azure_storage_account_key` and `private_key` headers.
- **Custom regex rules (`--rules`):** Loads additional named regex patterns from a JSON file.
- **Shannon entropy detection (`--entropy`):** Flags high-randomness candidate strings using per-character Shannon entropy, paired with credential-context matching and placeholder filtering to reduce noise.
- **Redacted by default:** matched secrets are printed as `sk-p...WK (158 chars)` with a SHA-256 `fingerprint` for deduplication. Use `--reveal` to print full values (fake or your own secrets only).
- **Provenance metadata:** Reports the matched value, detector type, entropy score (when applicable), blob SHA, commit SHA, file path, line number, author, and commit date.

## Requirements

- **Python 3.10+** (uses standard library modules only: `argparse`, `hashlib`, `json`, `math`, `re`, `subprocess`, `sys`, `pathlib`, `typing`).
- **Git** installed and available on your `PATH`.

## Usage

Run a basic scan using the built-in detectors:

```bash
python git_secret_scanner.py /path/to/repo
```

Enable Shannon entropy detection and load custom rules from a JSON file:

```bash
python git_secret_scanner.py /path/to/repo --rules rules.json --entropy --entropy-threshold 4.5
```

Scan high-entropy strings across lines even without credential keyword context:

```bash
python git_secret_scanner.py /path/to/repo --entropy --no-context-filter
```

### CLI Options

| Flag / Argument | Description | Default |
| --- | --- | --- |
| `repo_path` | Path to the local Git repository | Required |
| `--rules PATH` | Path to a JSON file defining extra regex rules | `None` |
| `--entropy` | Enable Shannon entropy detection for generic high-randomness tokens | `False` |
| `--entropy-threshold FLOAT` | Minimum Shannon entropy (bits per character) required to flag a candidate | `4.5` |
| `--reveal` | Print full secret values instead of redacted ones | `False` |
| `--no-context-filter` | Flag high-entropy strings even when credential keywords are absent on the line | `False` |

### Custom Rules JSON Format (`--rules`)

Provide a JSON array of objects containing `"name"` and `"pattern"` strings:

```json
[
  {
    "name": "slack_token",
    "pattern": "xox[baprs]-[0-9A-Za-z-]{10,48}"
  }
]
```

## Example Output

```json
{
  "repository": "/path/to/repo",
  "entropy_enabled": true,
  "entropy_threshold": 4.5,
  "findings_count": 1,
  "findings": [
    {
      "type": "github_token",
      "detector": "regex",
      "entropy": null,
      "match": "ghp_...AB (40 chars)",
      "fingerprint": "1a2b3c4d5e6f7a8b",
      "location": {
        "blob": "d0653c8ead05e8713afcf680da50c72dded6c143",
        "commit": "ed0a870c2c0575037c77e47d6ae910e97e85f0d3",
        "file_path": ".env.local",
        "line": 1
      },
      "author": "Developer <dev@example.com>",
      "date": "2026-11-30T10:24:58+01:00"
    }
  ]
}
```

Errors are written as JSON objects to `stderr` with a non-zero exit code (`1`), while valid scan results are written to `stdout` with exit code `0`.