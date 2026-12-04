# MCP Config Secret Scanner

Scans MCP client config files (Claude Desktop, Cursor, Cline, VS Code mcp.json) for security issues and config problems.

## Features

- **Secret detection**: Finds plaintext API keys (ANTHROPIC_API_KEY, OPENAI_API_KEY, etc.) in JSON and .env configs
- **Unpinned packages**: Detects unpinned `npx` and `uvx` commands that may break when packages update
- **Duplicate servers**: Identifies duplicate server names in MCP configs that cause conflicts
- **Risky commands**: Flags dangerous shell commands (`eval`, `bash -c | eval`, `ssh`, `sudo`, etc.)

## Why This Tool?

MCP client configs often contain secrets and fragile configurations. This scanner helps you:
- Prevent accidental API key leaks
- Avoid broken configs from unpinned dependencies
- Fix duplicate server name conflicts
- Reduce security risks from risky shell commands

## Installation

```bash
# Clone the repository
git clone https://github.com/your-org/mcp-config-secret-scanner.git
cd mcp-config-secret-scanner

# Install dependencies
pip install -e .

# Verify installation
python -m mcp_scanner.cli --help
```

## Usage

### Scan a specific file

```bash
python -m mcp_scanner.cli --file ~/.config/Claude/claude_desktop_config.json
```

### Scan a directory

```bash
python -m mcp_scanner.cli --dir ~/.config
```

### Discover and scan common locations

```bash
python -m mcp_scanner.cli --discover
```

### Output JSON for automation

```bash
python -m mcp_scanner.cli --file config.json --json
```

### Quiet mode (useful for CI)

```bash
python -m mcp_scanner.cli --file config.json --quiet
```

## Exit Codes

- `0`: No issues found
- `1`: Issues detected (or error)
- `2`: Invalid arguments

## Example Output

```
MCP Config Secret Scanner
========================================

[claude_desktop_config.json]
  Line 15 [CRITICAL] (secret): Potential API key exposure found
    → Move API keys to environment variables or a secrets manager.
  Line 23 [HIGH] (unpinned): Unpinned npx command found
    → Pin to a specific version: npx @model/service@x.x.x
  Line 42 [HIGH] (risky): Risky shell command detected: pipe to eval
    → Avoid shell commands that expose secrets.

========================================
Total issues: 3
Run with --json for machine-readable output.
```

## Supported Config Files

- `claude_desktop_config.json` (Claude Desktop)
- `mcp.json` (Cursor, Cline, VS Code)
- `.env` files (for environment variables)

## Security

- Runs completely offline
- Never sends data to external services
- Designed for local development environments

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Run tests: `python -m unittest discover tests`
4. Submit a pull request

## License

MIT License

Copyright (c) 2026 Asdale Dynamics, LLC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Credits

Developed by **Asdale Dynamics, LLC**  
For beginner-friendly AI education and tooling.
