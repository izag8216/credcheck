name: Pull Request

description: Submit changes to credcheck

body:
  - type: markdown
    attributes:
      value: |
        Thanks for submitting a PR! Please ensure:

        - [ ] Tests pass (`pytest`)
        - [ ] Lint passes (`ruff check src/ tests/`)
        - [ ] New features have tests
        - [ ] Documentation updated if needed

  - type: textarea
    id: description
    attributes:
      label: Description
      description: Summary of changes
    validations:
      required: true

  - type: textarea
    id: related
    attributes:
      label: Related Issues
      description: Any related issue numbers
