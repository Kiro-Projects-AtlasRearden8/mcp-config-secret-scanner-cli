"""
MCP Config Secret Scanner CLI
Scans MCP client config files for security issues and config problems.
"""

import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple


class Issue(NamedTuple):
    """Represents a single issue found in a config file."""
    file: str
    line: int
    severity: str  # 'critical', 'high', 'medium', 'low'
    category: str  # 'secret', 'unpinned', 'duplicate', 'risky'
    message: str
    suggestion: str


class MCPSecretScanner:
    """Scanner for MCP client config files."""
    
    # Patterns for common API key names in MCP configs
    API_KEY_PATTERNS = [
        r'(?i)(api[_-]?key|apikey|secret[_-]?key|token|credential)',
        r'(ANTHROPIC|OPENAI|GEMINI|MISTRAL|TOGETHER|OLLAMA)_API_KEY',
        r'OPENAI_API_KEY',
        r'ANTHROPIC_API_KEY',
        r'GEMINI_API_KEY',
        r'MISTRAL_API_KEY',
        r'TOGATHER_API_KEY',
        r'OLLAMA_API_KEY',
    ]
    
    # Risky shell command patterns
    RISKY_SHELL_PATTERNS = [
        (r'\bbash\s+-c\s+.*\|\s*eval\b', 'pipe to eval'),
        (r'\beval\s+', 'eval command'),
        (r'\bsudo\b', 'sudo command'),
        (r'\bssh\s+-', 'SSH with options'),
        (r'\b(op\s+login|aws\s+configure)\b', 'credentials setup'),
        (r'\$\(', 'command substitution in shell'),
        (r'`[^`]+`', 'backtick command substitution'),
    ]
    
    # MCP client config directory patterns
    CLIENT_CONFIGS = {
        'claude_desktop': '~/.config/Claude/claude_desktop_config.json',
        'cursor': '~/.config/Cursor/resources/app/extensions/mcp/mcp.json',
        'cline': '~/.config/Cline/mcp.json',
        'vscode': '~/.config/Code/User/globalStorage/.../mcp.json',
    }
    
    def __init__(self):
        self.issues: List[Issue] = []
    
    def scan_file(self, filepath: str) -> List[Issue]:
        """Scan a single file for issues."""
        self.issues = []
        
        if not os.path.exists(filepath):
            self.issues.append(Issue(
                file=filepath,
                line=0,
                severity='high',
                category='error',
                message=f'File not found: {filepath}',
                suggestion='Check the file path and try again.'
            ))
            return self.issues
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
        except (IOError, UnicodeDecodeError) as e:
            self.issues.append(Issue(
                file=filepath,
                line=0,
                severity='high',
                category='error',
                message=f'Could not read file: {e}',
                suggestion='Check file permissions and encoding.'
            ))
            return self.issues
        
        # Determine file type and scan accordingly
        is_json = filepath.endswith('.json')
        is_env = filepath.endswith('.env')
        
        if is_json:
            self._scan_json_file(filepath, lines)
        elif is_env:
            self._scan_env_file(filepath, lines)
        
        return self.issues
    
    def _scan_json_file(self, filepath: str, lines: List[str]) -> None:
        """Scan a JSON file for MCP-related issues."""
        # Track seen server names for duplicate detection
        server_names: Dict[str, int] = {}
        
        # Read entire content for multiline parsing
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
                data = json.loads(content)
        except json.JSONDecodeError:
            data = None
        
        # First, scan line by line for API keys and risky commands
        for line_num, line in enumerate(lines, 1):
            # Check for API key patterns in the line
            for pattern in self.API_KEY_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    self.issues.append(Issue(
                        file=filepath,
                        line=line_num,
                        severity='critical',
                        category='secret',
                        message=f'Potential API key exposure found',
                        suggestion='Move API keys to environment variables or a secrets manager. '
                                 'Never commit keys to version control.'
                    ))
                    break
            
            # Check for unpinned npx/uvx commands
            unpinned_npx = re.search(r'\bnpx\s+[^@\s]+(?!\s*@\s*[\d.]+)', line)
            unpinned_uvx = re.search(r'\buvx\s+[^@\s]+(?!\s*@\s*[\d.]+)', line)
            
            if unpinned_npx:
                self.issues.append(Issue(
                    file=filepath,
                    line=line_num,
                    severity='high',
                    category='unpinned',
                    message='Unpinned npx command found',
                    suggestion=f'Pin to a specific version: npx {unpinned_npx.group(0).split()[1]}@x.x.x'
                ))
            
            if unpinned_uvx:
                self.issues.append(Issue(
                    file=filepath,
                    line=line_num,
                    severity='high',
                    category='unpinned',
                    message='Unpinned uvx command found',
                    suggestion=f'Pin to a specific version: uvx {unpinned_uvx.group(0).split()[1]}@x.x.x'
                ))
            
            # Check for risky shell commands
            for pattern, description in self.RISKY_SHELL_PATTERNS:
                if re.search(pattern, line):
                    self.issues.append(Issue(
                        file=filepath,
                        line=line_num,
                        severity='high',
                        category='risky',
                        message=f'Risky shell command detected: {description}',
                        suggestion='Avoid shell commands that expose secrets. Use environment '
                                 'variables or secure credential injection instead.'
                    ))
                    break  # One issue per line for risky commands
        
        # Check for MCP server configs with unpinned npx/uvx
        if data and isinstance(data, dict):
            servers = data.get('servers', {})
            
            if isinstance(servers, dict):
                for server_name, server_config in servers.items():
                    if isinstance(server_config, dict):
                        self._check_server_npx(server_config, filepath, server_name)
            elif isinstance(servers, list):
                for i, server in enumerate(servers):
                    if isinstance(server, dict):
                        self._check_server_npx(server, filepath, server.get('name', f'index_{i}'))
        
        # Parse JSON for duplicate server names
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Check for servers array with duplicates
            if isinstance(data, dict):
                servers = data.get('servers', {})
                
                if isinstance(servers, dict):
                    for name in servers.keys():
                        if name in server_names:
                            self.issues.append(Issue(
                                file=filepath,
                                line=1,  # Line number not precise for JSON structure
                                severity='medium',
                                category='duplicate',
                                message=f'Duplicate server name: "{name}"',
                                suggestion='Each server name must be unique. Rename or remove duplicates.'
                            ))
                        server_names[name] = 1
                
                elif isinstance(servers, list):
                    for i, server in enumerate(servers):
                        if isinstance(server, dict) and 'name' in server:
                            name = server['name']
                            if name in server_names:
                                self.issues.append(Issue(
                                    file=filepath,
                                    line=1,
                                    severity='medium',
                                    category='duplicate',
                                    message=f'Duplicate server name: "{name}" at index {i}',
                                    suggestion='Each server name must be unique. Rename or remove duplicates.'
                                ))
                            server_names[name] = 1
        
        except json.JSONDecodeError:
            pass  # JSON parsing errors are already captured as issues
    
    def _check_server_npx(self, server_config: dict, filepath: str, server_name: str) -> None:
        """Check a server config for unpinned npx/uvx commands."""
        command = server_config.get('command', '')
        args = server_config.get('args', [])
        
        if not isinstance(args, list):
            args = [args] if args else []
        
        # Check for npx/uvx commands with unpinned packages
        if command in ('npx', 'uvx'):
            # First, check if args contain a package without version
            for i, arg in enumerate(args):
                if isinstance(arg, str):
                    # Check if this looks like a package reference
                    if arg.startswith('@') or '.' in arg or '/' in arg:
                        # Check if it has a version pin
                        if not re.search(r'@[\d.]+', arg):
                            self.issues.append(Issue(
                                file=filepath,
                                line=1,  # Line number not precise for JSON structure
                                severity='high',
                                category='unpinned',
                                message=f'Unpinned {command} package in server "{server_name}": {arg}',
                                suggestion=f'Pin to a specific version: {command} {arg}@x.x.x'
                            ))
                            break  # Only report once per server
    
    def _scan_env_file(self, filepath: str, lines: List[str]) -> None:
        """Scan a .env file for API key exposure."""
        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            
            # Skip empty lines and comments
            if not stripped or stripped.startswith('#'):
                continue
            
            # Check for key=value patterns with potential secrets
            if '=' in stripped:
                key = stripped.split('=')[0].strip()
                
                for pattern in self.API_KEY_PATTERNS:
                    if re.search(pattern, key, re.IGNORECASE):
                        self.issues.append(Issue(
                            file=filepath,
                            line=line_num,
                            severity='critical',
                            category='secret',
                            message=f'API key exposed in env file: {key}',
                            suggestion='Use a secrets manager or inject via environment at runtime. '
                                     'Never commit .env files to version control.'
                        ))
                        break
            
            # Check for risky commands in env files (e.g., bash -c "...")
            for pattern, description in self.RISKY_SHELL_PATTERNS:
                if re.search(pattern, line):
                    self.issues.append(Issue(
                        file=filepath,
                        line=line_num,
                        severity='high',
                        category='risky',
                        message=f'Risky shell command in env: {description}',
                        suggestion='Avoid shell commands in env files. Use scripts instead.'
                    ))
                    break
    
    def scan_directory(self, directory: str, recursive: bool = False) -> List[Issue]:
        """Scan a directory for MCP config files."""
        self.issues = []
        
        # Known MCP config file patterns
        config_files = [
            'mcp.json',
            'claude_desktop_config.json',
            'config.json',
        ]
        
        for root, dirs, files in os.walk(directory):
            for filename in files:
                if any(cfg in filename for cfg in config_files):
                    filepath = os.path.join(root, filename)
                    self.scan_file(filepath)
            
            if not recursive:
                break
        
        return self.issues
    
    def get_fix_list(self) -> List[str]:
        """Generate a human-readable list of fixes."""
        if not self.issues:
            return ['No issues found. Config appears secure.']
        
        fix_list = []
        current_file = None
        
        for issue in self.issues:
            if issue.file != current_file:
                current_file = issue.file
                fix_list.append(f'\n[{os.path.basename(issue.file)}]')
            
            fix_list.append(
                f'  Line {issue.line} [{issue.severity.upper()}] '
                f'({issue.category}): {issue.message}\n'
                f'    → {issue.suggestion}'
            )
        
        return fix_list


def discover_configs() -> List[str]:
    """Discover common MCP config file locations."""
    configs = []
    home = Path.home()
    
    # Claude Desktop
    claude_path = home / '.config' / 'Claude' / 'claude_desktop_config.json'
    if claude_path.exists():
        configs.append(str(claude_path))
    
    # Cursor (common location)
    cursor_path = home / '.config' / 'Cursor' / 'resources' / 'app' / 'extensions' / 'mcp' / 'mcp.json'
    if cursor_path.exists():
        configs.append(str(cursor_path))
    else:
        # Alternative Cursor location
        cursor_alt = home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'claude-research' / 'mcp.json'
        if cursor_alt.exists():
            configs.append(str(cursor_alt))
    
    # Cline
    cline_path = home / '.config' / 'Cline' / 'mcp.json'
    if cline_path.exists():
        configs.append(str(cline_path))
    
    # VS Code (attempt common locations)
    vscode_paths = [
        home / '.config' / 'Code' / 'User' / 'globalStorage' / 'anthropics' / 'claude-vscode' / 'mcp.json',
        home / '.vscode' / 'extensions' / 'anthropics' / 'claude-vscode' / 'mcp.json',
    ]
    for path in vscode_paths:
        if path.exists():
            configs.append(str(path))
            break
    
    return configs


def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Scan MCP client config files for security issues and config problems.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s --file ~/.config/Claude/claude_desktop_config.json
  %(prog)s --dir ~/.config
  %(prog)s --discover
        '''
    )
    
    parser.add_argument('--file', '-f', help='Specific config file to scan')
    parser.add_argument('--dir', '-d', help='Directory to scan recursively')
    parser.add_argument('--discover', action='store_true', help='Discover and scan common MCP config locations')
    parser.add_argument('--json', action='store_true', help='Output results as JSON')
    parser.add_argument('--quiet', '-q', action='store_true', help='Suppress summary output')
    
    args = parser.parse_args()
    
    scanner = MCPSecretScanner()
    
    if args.file:
        scanner.scan_file(args.file)
    elif args.dir:
        scanner.scan_directory(args.dir, recursive=not args.quiet)
    elif args.discover:
        configs = discover_configs()
        if not configs:
            if not args.quiet:
                print('No common MCP config files found.')
                print('Run with --dir to scan a specific directory.')
            sys.exit(0)
        for config in configs:
            scanner.scan_file(config)
    else:
        parser.print_help()
        sys.exit(1)
    
    issues = scanner.issues
    
    if args.json:
        result = {
            'total_issues': len(issues),
            'by_category': {},
            'by_severity': {},
            'issues': [
                {
                    'file': issue.file,
                    'line': issue.line,
                    'severity': issue.severity,
                    'category': issue.category,
                    'message': issue.message,
                    'suggestion': issue.suggestion,
                }
                for issue in issues
            ]
        }
        # Aggregate counts
        for issue in issues:
            result['by_category'][issue.category] = result['by_category'].get(issue.category, 0) + 1
            result['by_severity'][issue.severity] = result['by_severity'].get(issue.severity, 0) + 1
        print(json.dumps(result, indent=2))
    else:
        if not args.quiet:
            print(f'\nMCP Config Secret Scanner')
            print(f'="=' * 40)
            print(f'Scanned: {len(issues)} issues found\n')
        
        for fix in scanner.get_fix_list():
            print(fix)
        
        if not args.quiet:
            print(f'\n="=' * 40)
            print(f'Total issues: {len(issues)}')
            if issues:
                print('Run with --json for machine-readable output.')
                sys.exit(1)
            else:
                print('All clear! ✓')
                sys.exit(0)


if __name__ == '__main__':
    main()
