"""
Integration tests for MCP Config Secret Scanner CLI.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest


class TestCLIIntegration(unittest.TestCase):
    """Test CLI integration."""
    
    def test_cli_scans_single_file(self):
        """Test scanning a single file via CLI."""
        config = {
            "servers": {
                "test": {
                    "env": {
                        "ANTHROPIC_API_KEY": "sk-ant-xxx"
                    }
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            result = subprocess.run(
                [sys.executable, '-m', 'mcp_scanner.cli', '--file', temp_file],
                capture_output=True,
                text=True
            )
            
            # Should detect the issue
            self.assertIn('API key', result.stdout, "Output should mention API key")
            self.assertEqual(result.returncode, 1, "Should exit with error code when issues found")
        finally:
            os.unlink(temp_file)
    
    def test_cli_discover_mode(self):
        """Test discover mode."""
        result = subprocess.run(
            [sys.executable, '-m', 'mcp_scanner.cli', '--discover'],
            capture_output=True,
            text=True
        )
        
        # Should run without error (may or may not find configs)
        self.assertIn(result.returncode, [0, 1])
    
    def test_cli_json_output(self):
        """Test JSON output format."""
        config = {
            "servers": {
                "test": {
                    "env": {
                        "OPENAI_API_KEY": "sk-openai-xxx"
                    }
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            result = subprocess.run(
                [sys.executable, '-m', 'mcp_scanner.cli', '--file', temp_file, '--json'],
                capture_output=True,
                text=True
            )
            
            # Should produce valid JSON
            output = json.loads(result.stdout)
            
            self.assertIn('total_issues', output)
            self.assertIn('issues', output)
            self.assertIsInstance(output['issues'], list)
        finally:
            os.unlink(temp_file)
    
    def test_cli_help(self):
        """Test CLI help output."""
        result = subprocess.run(
            [sys.executable, '-m', 'mcp_scanner.cli', '--help'],
            capture_output=True,
            text=True
        )
        
        self.assertIn('scan', result.stdout.lower(), "Help should mention scanning")
        self.assertEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
