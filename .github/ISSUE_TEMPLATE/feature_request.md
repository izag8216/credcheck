name: Feature Request

description: Request a new feature for credcheck

labels: [enhancement]

body:
  - type: markdown
    attributes:
      value: |
        Thanks for suggesting a feature! Please describe what you'd like to see.

  - type: textarea
    id: feature
    attributes:
      label: Feature Description
      description: A clear description of the feature
      placeholder: Describe the feature here...
    validations:
      required: true

  - type: textarea
    id: use-case
    attributes:
      label: Use Case
      description: How would this feature be useful?
      placeholder: |
        As a developer, I would like to...
    validations:
      required: true

  - type: textarea
    id: alternatives
    attributes:
      label: Alternatives Considered
      description: Any alternatives you've considered
