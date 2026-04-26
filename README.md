# CREDCHECK

[![header](https://raw.githubusercontent.com/izag8216/credcheck/master/assets/header.svg)](https://github.com/izag8216/credcheck)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-DC143C?style=for-the-badge)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-v0.1.0-blue?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/credcheck)
[![macOS](https://img.shields.io/badge/macOS-ready-red?style=for-the-badge&logo=apple&logoColor=white)](https://apple.com)

[English](#) | [Japanese](README.ja.md)

**credcheck** is a local secret scanner for detecting leaked API keys, JWT tokens, passwords, private keys, and other sensitive credentials in your codebase. Works offline, respects .gitignore, and integrates with pre-commit hooks.

## Features

- **Comprehensive Pattern Detection** -- Detects AWS/GCP/OpenAI/GitHub/Slack/Stripe tokens, JWTs, private keys, database URLs, and more
- **Severity Filtering** -- Focus on high-risk findings with `--severity high`
- **Gitignore Aware** -- Automatically respects your .gitignore patterns
- **Secret Masking** -- In-place masking with automatic backups
- **Pre-commit Integration** -- One-command hook installation
- **CI/CD Friendly** -- JSON output format for automation
- **Whitelist Support** -- Suppress false positives with custom patterns

## Installation

### pipx (Recommended)
```bash
pipx install credcheck
```

### pip
```bash
pip install credcheck
```

### From Source
```bash
git clone https://github.com/izag8216/credcheck.git
cd credcheck
pip install -e .
```

## Quick Start

### Scan for Secrets
```bash
credcheck scan ./src --severity high
```

### Export JSON Report
```bash
credcheck scan . --format json --output report.json
```

### Mask Secrets In-Place
```bash
credcheck mask ./src --in-place --backup
```

### Install Pre-commit Hook
```bash
credcheck hook install --pre-commit
```

## Usage

### Scan Command
```
credcheck scan [PATH] [OPTIONS]

Options:
  -s, --severity {high,medium,low}  Minimum severity to report
  -f, --format {text,json,quiet}    Output format (default: text)
  -o, --output PATH                  Output file for JSON
  -w, --whitelist PATTERN            Additional glob patterns to ignore
```

### Mask Command
```
credcheck mask [PATH] [OPTIONS]

Options:
  -i, --in-place                     Modify files in place (required)
  --no-backup                        Skip backup file creation
  -s, --severity {high,medium,low}  Minimum severity to mask
```

### Hook Command
```
credcheck hook install --pre-commit
```

## Detected Patterns

| Category | Types |
|----------|-------|
| Cloud Provider | AWS Access Keys, AWS Secret Keys, GCP API Keys |
| Auth Tokens | JWT Tokens, Bearer Tokens, Authorization Headers |
| Private Keys | RSA, EC, OpenSSH, PGP Private Keys |
| API Keys | OpenAI, GitHub, Slack, Stripe, SendGrid, Twilio, Discord |
| Database | PostgreSQL, MySQL, MongoDB, Redis Connection URLs |
| Generic | Password Assignments, Secret Tokens, API Key Assignments |

## Examples

### Basic Scan
```bash
credcheck scan .
```

### High-Severity Only
```bash
credcheck scan ./src --severity high
```

### CI/CD Integration
```bash
credcheck scan . --format json --output report.json
# Check exit code: 0 = clean, 1 = secrets found
```

### Mask with Backup
```bash
credcheck mask ./src --in-place --backup
```

## Development

```bash
git clone https://github.com/izag8216/credcheck
cd credcheck
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src/ tests/ && pytest
```

## Tech Stack

| Component | Choice |
|-----------|--------|
| Language | Python 3.10+ |
| CLI | `argparse` (stdlib) |
| Patterns | `re` (stdlib) |
| File Ops | `pathlib` (stdlib) |

## License

MIT License -- see [LICENSE](LICENSE) for details.
