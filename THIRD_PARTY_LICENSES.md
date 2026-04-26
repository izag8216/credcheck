# Third Party Licenses

credcheck is released under the MIT License. This document acknowledges the following third party components used in development and testing.

## Development Dependencies

### pytest (Testing Framework)
- License: MIT
- Version Used: >=7.0
- URL: https://pytest.org/

### pytest-cov (Coverage Plugin)
- License: MIT
- Version Used: >=4.0
- URL: https://pytest-cov.readthedocs.io/

### ruff (Linter)
- License: MIT
- Version Used: >=0.1.0
- URL: https://beta.ruff.rs/

## Runtime Dependencies

credcheck uses only Python standard library components:
- `re` - Regular expressions
- `pathlib` - Object-oriented filesystem paths
- `argparse` - Command-line parsing
- `json` - JSON encoding/decoding
- `fnmatch` - Filename matching
- `shutil` - File operations
- `time` - Time functions

No third-party runtime dependencies are required.

## Notes

All components listed above are used under their respective open source licenses. The MIT License is compatible with credcheck's MIT License distribution.
