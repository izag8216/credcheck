# Contributing to credcheck

Thank you for your interest in contributing to credcheck!

## Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/izag8216/credcheck.git
   cd credcheck
   ```

2. Create a virtual environment:
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   ```

3. Install development dependencies:
   ```bash
   pip install -e ".[dev]"
   ```

## Running Tests

```bash
pytest
```

## Running Linters

```bash
ruff check src/ tests/
```

## Code Style

- Follow PEP 8
- Use type hints where possible
- Write docstrings for public functions

## Pull Request Process

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new features
5. Ensure tests and lints pass
6. Submit a pull request

## Reporting Issues

- Use the GitHub issue tracker
- Include your credcheck version (`credcheck --version`)
- Include Python version
- Provide minimal reproduction steps
