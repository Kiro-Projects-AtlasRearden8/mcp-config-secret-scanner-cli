# MCP Config Secret Scanner - Status

## What Was Built

A Python CLI tool that scans MCP client config files (Claude Desktop, Cursor, Cline, VS Code mcp.json) for security issues and config problems:

- **Secret detection**: Finds plaintext API keys (ANTHROPIC_API_KEY, OPENAI_API_KEY, etc.) in JSON and .env configs
- **Unpinned packages**: Detects unpinned `npx` and `uvx` commands that may break when packages update
- **Duplicate servers**: Identifies duplicate server names in MCP configs that cause conflicts
- **Risky commands**: Flags dangerous shell commands (`eval`, `bash -c | eval`, `ssh`, `sudo`, etc.)

## How to Run

```bash
# Install (optional)
pip install -e .

# Scan a specific file
python -m mcp_scanner.cli --file ~/.config/Claude/claude_desktop_config.json

# Scan a directory
python -m mcp_scanner.cli --dir ~/.config

# Discover and scan common locations
python -m mcp_scanner.cli --discover

# JSON output for automation
python -m mcp_scanner.cli --file config.json --json
```

## Verification Results

- **Tests**: All 14 tests pass (`python -m unittest discover tests -v`)
- **CLI help**: Works correctly
- **File scanning**: Correctly identifies issues in test configs
- **Integration**: CLI properly scans files and directories

## Known Gaps

- No CI/CD pipeline (as per instructions - no .github/workflows)
- No GitHub remote repository (as per instructions - no push/publish)
- Only reads local files (designed for offline, privacy-respecting use)
- No automatic config fixing (read-only scanner)

## Files Created

- `mcp_scanner/scanner.py` - Core scanner logic
- `mcp_scanner/cli.py` - CLI entry point
- `mcp_scanner/__init__.py` - Package marker
- `tests/test_scanner.py` - Unit tests (14 tests)
- `tests/test_integration.py` - CLI integration tests
- `tests/__init__.py` - Test package marker
- `setup.py` - Installation metadata
- `README.md` - Documentation with usage examples
- `LICENSE` - MIT license (Copyright 2026 Asdale Dynamics, LLC)
- `idea.md` - Project concept and validation
