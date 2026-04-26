# credcheck PRD -- Local Secret Scanner

## 1. Problem Statement

API keys, JWTs, passwords, and secret keys routinely leak into git repositories through `.env` files and configuration files. Existing tools like `gitleaks` and `truffleHog` focus on git history scanning rather than real-time working directory scanning. Developers need a fast, local CLI that can proactively detect secrets before they reach version control.

## 2. Solution Overview

`credcheck` is a standalone Python CLI that recursively scans working directories for exposed secrets. It respects `.gitignore`, supports whitelisting for known-safe patterns, masks detected secrets in output, and integrates with pre-commit hooks.

## 3. Architecture

### System Design

```
credcheck/
├── src/credcheck/
│   ├── __init__.py
│   ├── cli.py          # Entry point + arg parsing
│   ├── scanner.py      # Core file scanning engine
│   ├── patterns.py     # Secret detection regexes
│   ├── masker.py       # Secret masking utilities
│   ├── gitignore.py    # .gitignore parser
│   ├── whitelist.py     # False positive suppression
│   └── hook.py         # Pre-commit hook generator
├── tests/
├── docs/
├── examples/
└── pyproject.toml
```

### Technology Stack

- Python 3.10+ (stdlib only for core, no heavy dependencies)
- `regex` for complex pattern matching
- `rich` for formatted terminal output

## 4. Feature Specifications

### 4.1 scan -- Directory Secret Scanner

**Description:** Recursively scan directories for secret patterns.

**Acceptance Criteria:**
- [ ] Scan all text files matching include/exclude patterns
- [ ] Detect: AWS keys, GitHub tokens, JWTs, SSH private keys, API keys, database passwords, generic secrets
- [ ] Respect .gitignore patterns
- [ ] Output: file path, line number, secret type, severity, masked value
- [ ] Severity levels: high (definite secret), medium (probable), low (possible)

**CLI Interface:**
```
credcheck scan ./src --severity high
credcheck scan ./src --format json --output report.json
credcheck scan ./src --include "*.py,*.yaml" --exclude "test_*.py"
```

### 4.2 mask -- In-Place Secret Masking

**Description:** Replace detected secrets with placeholder text.

**Acceptance Criteria:**
- [ ] Backup original files before modification
- [ ] Replace secrets with `[REDACTED]` or custom placeholder
- [ ] Support dry-run mode
- [ ] Generate a mapping file for unmasking

**CLI Interface:**
```
credcheck mask ./src --in-place --backup
credcheck mask ./src --placeholder "[CREDCHECK_SECRET]" --dry-run
```

### 4.3 hook -- Pre-Commit Hook Installer

**Description:** Install pre-commit hook that runs credcheck before commit.

**Acceptance Criteria:**
- [ ] Generate `.git/hooks/pre-commit` script
- [ ] Support uninstall/reinstall
- [ ] Configurable severity threshold
- [ ] Exit non-zero if secrets detected

**CLI Interface:**
```
credcheck hook install --pre-commit
credcheck hook uninstall --pre-commit
credcheck hook status
```

### 4.4 init -- Configuration Generator

**Description:** Initialize credcheck configuration in project.

**Acceptance Criteria:**
- [ ] Create `.credcheck.yml` with defaults
- [ ] Support custom whitelist patterns
- [ ] Support custom secret patterns

**CLI Interface:**
```
credcheck init
credcheck init --force
```

## 5. Detection Patterns

| Type | Pattern | Severity |
|------|---------|----------|
| AWS Access Key | `AKIA[0-9A-Z]{16}` | high |
| AWS Secret Key | `(?i)aws_secret.*['\"][0-9a-zA-Z/+=]{40}['\"]` | high |
| GitHub Token | `ghp_[0-9a-zA-Z]{36}` | high |
| GitHub OAuth | `gho_[0-9a-zA-Z]{36}` | high |
| JWT | `eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*` | high |
| SSH Private Key | `-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----` | high |
| Generic API Key | `(?i)(api[_-]?key|apikey|secret[_-]?key).*['\"][0-9a-zA-Z]{20,}['\"]` | medium |
| Database URL | `(?i)(mysql|postgres|sqlite|mongodb)://.*:.*@` | high |
| Password in URL | `://[^:]+:[^@]+@` | medium |
| Generic Secret | `(?i)secret|password|token|credential.*['\"][0-9a-zA-Z]{16,}['\"]` | low |

## 6. Testing Strategy

- Unit tests for each pattern (true positive/negative cases)
- Integration tests for scanner with temp directories
- Edge case tests: binary files, large files, unicode filenames
- Mock .gitignore scenarios

## 7. Milestones

### M1: Core Scanner (S)
- Project scaffold + pyproject.toml
- Basic file walking
- 5 high-severity patterns
- CLI: `scan` command with text output

### M2: Advanced Detection + Output (M)
- All 10 patterns
- JSON/JSONL output formats
- .gitignore respect
- Severity filtering

### M3: Mask + Hook (M)
- In-place masking with backup
- Pre-commit hook generator
- Configuration file support

### M4: Polish + Publish (S)
- Whitelist management
- Rich terminal output
- CI/CD setup
- THIRD_PARTY_LICENSES.md
- README with custom SVG header

## 8. Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| False positives in config files | Whitelist + `--trust` flag for known-safe files |
| Performance on large repos | Parallel scanning with `concurrent.futures` |
| Missing edge cases | Comprehensive test suite with 80%+ coverage |

## 9. Out of Scope

- Git history scanning (use gitleaks for that)
- Secret generation/validation
- Cloud integration
- GUI interface

## 10. License

MIT License
