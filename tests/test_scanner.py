"""
Tests for MCP Config Secret Scanner.
"""

import json
import os
import tempfile
import unittest
from mcp_scanner.scanner import MCPSecretScanner, discover_configs


class TestMCPSecretScanner(unittest.TestCase):
    """Test cases for MCPSecretScanner."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.scanner = MCPSecretScanner()
    
    def test_scan_json_with_api_key(self):
        """Test detection of API key in JSON config."""
        config = {
            "servers": {
                "anthropic": {
                    "command": "npx",
                    "args": ["-y", "@model/anthropic"],
                    "env": {
                        "ANTHROPIC_API_KEY": "sk-ant-xxx123"
                    }
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            # Should detect the API key
            secret_issues = [i for i in issues if i.category == 'secret']
            self.assertGreater(len(secret_issues), 0, "Should detect API key")
            
            for issue in secret_issues:
                self.assertEqual(issue.severity, 'critical', "API key should be critical severity")
        finally:
            os.unlink(temp_file)
    
    def test_scan_json_with_unpinned_npx(self):
        """Test detection of unpinned npx command."""
        config = {
            "servers": {
                "test": {
                    "command": "npx",
                    "args": ["@model/service"]
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            unpinned_issues = [i for i in issues if i.category == 'unpinned']
            self.assertGreater(len(unpinned_issues), 0, "Should detect unpinned npx")
        finally:
            os.unlink(temp_file)
    
    def test_scan_json_with_pinned_npx(self):
        """Test that pinned npx commands don't trigger warnings."""
        config = {
            "servers": {
                "test": {
                    "command": "npx",
                    "args": ["@model/service@1.2.3"]
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            unpinned_issues = [i for i in issues if i.category == 'unpinned']
            self.assertEqual(len(unpinned_issues), 0, "Pinned npx should not trigger warning")
        finally:
            os.unlink(temp_file)
    
    def test_scan_json_with_duplicate_servers(self):
        """Test detection of duplicate server names."""
        config = {
            "servers": [
                {"name": "anthropic", "command": "npx", "args": ["@model/anthropic"]},
                {"name": "anthropic", "command": "npx", "args": ["@model/anthropic"]},
            ]
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            duplicate_issues = [i for i in issues if i.category == 'duplicate']
            self.assertGreater(len(duplicate_issues), 0, "Should detect duplicate server names")
        finally:
            os.unlink(temp_file)
    
    def test_scan_env_file_with_api_key(self):
        """Test detection of API key in .env file."""
        env_content = """# Environment file
ANTHROPIC_API_KEY=sk-ant-xxx123
OPENAI_API_KEY=sk-openai-xxx456
NORMAL_VAR=some_value
"""
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.env', delete=False) as f:
            f.write(env_content)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            secret_issues = [i for i in issues if i.category == 'secret']
            self.assertGreater(len(secret_issues), 0, "Should detect API keys in env file")
        finally:
            os.unlink(temp_file)
    
    def test_scan_risky_shell_command(self):
        """Test detection of risky shell commands."""
        config = {
            "servers": {
                "test": {
                    "command": "bash",
                    "args": ["-c", "eval $(op login)"]
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            risky_issues = [i for i in issues if i.category == 'risky']
            self.assertGreater(len(risky_issues), 0, "Should detect risky shell command")
        finally:
            os.unlink(temp_file)
    
    def test_scan_file_not_found(self):
        """Test handling of non-existent file."""
        issues = self.scanner.scan_file('/nonexistent/path/config.json')
        
        self.assertGreater(len(issues), 0, "Should report file not found")
        error_issues = [i for i in issues if i.category == 'error']
        self.assertGreater(len(error_issues), 0, "Should have error category")
    
    def test_scan_empty_json(self):
        """Test scanning empty or minimal JSON."""
        config = {}
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            issues = self.scanner.scan_file(temp_file)
            
            # Should not crash on empty config
            self.assertIsInstance(issues, list)
        finally:
            os.unlink(temp_file)
    
    def test_get_fix_list(self):
        """Test generation of human-readable fix list."""
        config = {
            "servers": {
                "test": {
                    "env": {
                        "API_KEY": "value"
                    }
                }
            }
        }
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(config, f)
            temp_file = f.name
        
        try:
            self.scanner.scan_file(temp_file)
            fix_list = self.scanner.get_fix_list()
            
            self.assertIsInstance(fix_list, list)
            self.assertGreater(len(fix_list), 0, "Should have fix suggestions")
        finally:
            os.unlink(temp_file)


class TestDiscoverConfigs(unittest.TestCase):
    """Test config discovery."""
    
    def test_discover_configs_returns_list(self):
        """Test that discover_configs returns a list."""
        configs = discover_configs()
        self.assertIsInstance(configs, list)


if __name__ == '__main__':
    unittest.main()
