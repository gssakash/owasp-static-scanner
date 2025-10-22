
#TODO: Update tests to match the updates on owasp file once ready.
import unittest
import os
import tempfile
import shutil
from collections import defaultdict

# Import the functions and constants from the checker module
# Assuming the checker module is accessible as 'owasp_checker'
from scanner_tool.owasp_checker import (
    check_broken_access_control_a01,
    check_crypto_failures_a02,
    check_injection_a03,
    check_security_misconfiguration_a05,
    check_auth_failures_a07,
    check_logging_failures_a09,
    check_ssrf_a10,
    check_vulnerable_components_a06,
    run_owasp_scan,
    WEAK_SECRET_KEYS,
    VULNERABLE_PACKAGES
)

class TestOwaspScanner(unittest.TestCase):
    """
    Unit tests for the OWASP checker security analysis functions.
    Uses temporary directories to simulate a project environment.
    """

    def setUp(self):
        """Create a temporary directory for tests to run in."""
        self.test_dir = tempfile.mkdtemp()
        self.findings = defaultdict(list)
        self.temp_file_path = os.path.join(self.test_dir, 'app.py')

    def tearDown(self):
        """Clean up the temporary directory after each test."""
        shutil.rmtree(self.test_dir)

    def _create_file(self, content, filename='app.py', subdirectory=None):
        """Helper to create a file with given content in the temporary directory."""
        if subdirectory:
            full_dir = os.path.join(self.test_dir, subdirectory)
            os.makedirs(full_dir, exist_ok=True)
            path = os.path.join(full_dir, filename)
        else:
            path = os.path.join(self.test_dir, filename)

        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
        return path

    # --- A05: Security Misconfiguration Tests ---
    def test_a05_weak_secret_key_detection(self):
        """Test detection of weak or default secret keys."""
        content = f"SECRET_KEY = '{WEAK_SECRET_KEYS[0]}'"
        self._create_file(content)
        check_security_misconfiguration_a05(self.temp_file_path, content, self.findings)
        self.assertIn('A05', self.findings)
        self.assertTrue(any("Weak Secret Key" in f for f in self.findings['A05']))

    def test_a05_debug_mode_detection(self):
        """Test detection of debug mode enabled."""
        content = "app.run(debug=True)"
        self._create_file(content)
        check_security_misconfiguration_a05(self.temp_file_path, content, self.findings)
        self.assertIn('A05', self.findings)
        self.assertTrue(any("Debug/Development mode" in f for f in self.findings['A05']))

    # --- A03: Injection Tests ---
    def test_a03_os_command_injection_detection(self):
        """Test detection of unsafe os.system use."""
        content = "import os; os.system('echo ' + user_input)"
        self._create_file(content)
        check_injection_a03(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Command Injection Risk" in f for f in self.findings['A03']))

    def test_a03_sql_injection_detection(self):
        """Test detection of unsafe raw SQL formatting."""
        content = 'db.execute(f"SELECT * FROM users WHERE id={user_id}")'
        self._create_file(content)
        check_injection_a03(self.temp_file_path, content, self.findings)
        self.assertTrue(any("SQL Injection Risk" in f for f in self.findings['A03']))

    # --- A01: Broken Access Control Tests (Heuristic) ---
    def test_a01_missing_auth_heuristic(self):
        """Test detection of routes without obvious auth decorators."""
        content = """
from flask import Flask
app = Flask(__name__)

@app.route('/admin')
def admin_page():
    return 'Sensitive Data'

@app.route('/public')
def public_page():
    return 'Public Data'
"""
        self._create_file(content)
        check_broken_access_control_a01(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Potential A01 Risk" in f for f in self.findings['A01']))

    def test_a01_auth_present_no_flag(self):
        """Test that auth decorators prevent the A01 flag."""
        content = """
from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.route('/admin')
@login_required
def admin_page():
    return 'Sensitive Data'
"""
        self._create_file(content)
        check_broken_access_control_a01(self.temp_file_path, content, self.findings)
        self.assertNotIn('A01', self.findings)

    # --- A10: SSRF Tests ---
    def test_a10_ssrf_detection(self):
        """Test detection of external request libraries."""
        content = "import requests; requests.get(user_url)"
        self._create_file(content)
        check_ssrf_a10(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Potential SSRF Risk" in f for f in self.findings['A10']))

    # --- A02: Cryptographic Failures Tests ---
    def test_a02_weak_crypto_detection(self):
        """Test detection of weak hashing algorithms (MD5)."""
        content = "import hashlib; hash = hashlib.md5(data).hexdigest()"
        self._create_file(content)
        check_crypto_failures_a02(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Insecure Hashing" in f for f in self.findings['A02']))

    def test_a02_hardcoded_credential_detection(self):
        """Test detection of hardcoded credentials."""
        content = "api_key = 'sk_live_12345'"
        self._create_file(content)
        check_crypto_failures_a02(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Hardcoded Credential" in f for f in self.findings['A02']))

    # --- A07: Identification and Authentication Failures Tests ---
    def test_a07_insecure_jwt_detection(self):
        """Test detection of JWT decode with verification disabled."""
        content = "import jwt; payload = jwt.decode(token, key, verify=False)"
        self._create_file(content)
        check_auth_failures_a07(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Insecure Auth (A07)" in f for f in self.findings['A07']))

    # --- A09: Security Logging and Monitoring Failures Tests ---
    def test_a09_sensitive_logging_detection(self):
        """Test detection of printing sensitive data."""
        content = "import logging; password = 'secret'; logging.info(f'User logged in with password: {password}')"
        self._create_file(content)
        check_logging_failures_a09(self.temp_file_path, content, self.findings)
        self.assertTrue(any("Sensitive Data Logging (A09)" in f for f in self.findings['A09']))

    # --- A06: Vulnerable Components Tests (Using requirements.txt) ---
    def test_a06_vulnerable_dependency_detected(self):
        """Test detection of a pinned, vulnerable dependency."""
        # Set requests to an intentionally low version using requirements.txt format
        content = f"requests==2.0.0"  # Should be flagged as < 2.29.0
        self._create_file(content, filename='requirements.txt')
        check_vulnerable_components_a06(self.test_dir, self.findings)
        self.assertTrue(any("CRITICAL: Dependency update required." in f for f in self.findings['A06']))

    def test_a06_safe_version_pinned_warning(self):
        """Test that a pinned, but safe version, raises a warning about pinning."""
        # Set requests to an intentionally high version, but pinned
        content = f"requests==2.30.0"  # Should raise a Pinned Dependency warning
        self._create_file(content, filename='requirements.txt')
        check_vulnerable_components_a06(self.test_dir, self.findings)
        self.assertTrue(any("Pinned Dependency (A06)" in f for f in self.findings['A06']))
        self.assertFalse(any("CRITICAL: Dependency update required." in f for f in self.findings['A06']))

    def test_a06_constraint_vulnerable_version_detected(self):
        """Test detection of a constraint that allows vulnerable versions."""
        vulnerable_threshold = VULNERABLE_PACKAGES['jinja2'] # e.g., 3.1.0
        # Set constraint to explicitly allow vulnerable versions
        content = f"jinja2<{vulnerable_threshold}"
        self._create_file(content, filename='requirements.txt')
        check_vulnerable_components_a06(self.test_dir, self.findings)
        self.assertTrue(any("explicitly allows the insecure version" in f for f in self.findings['A06']))

    # --- Comprehensive Scan Test ---
    def test_run_owasp_scan_comprehensive(self):
        """Test the main scan function with multiple files and vulnerabilities."""

        # File 1: Python file with code vulnerabilities
        code_content = """
# app/config.py
SECRET_KEY = 'super-secret-key' # A05
db.execute(f"SELECT * FROM users WHERE name='{name}'") # A03
"""
        self._create_file(code_content, filename='config.py', subdirectory='app')

        # File 2: Python file with auth and crypto vulnerabilities
        crypto_content = """
# app/auth.py
import hashlib
def hash_pass(p):
    return hashlib.sha1(p.encode()).hexdigest() # A02
api_key = 'hardcoded_key' # A02
"""
        self._create_file(crypto_content, filename='auth.py', subdirectory='app')

        # Dependency file with A06 vulnerability (requests pinned to old version)
        deps_content = f"""
requests==2.0.0 # A06 (Vulnerable)
jinja2>=3.1.0 # Safe
"""
        self._create_file(deps_content, filename='requirements.txt')

        status, summary = run_owasp_scan(self.test_dir)

        # Expected findings: A05 (1), A03 (1), A02 (2), A06 (1). Total: 5
        self.assertEqual(status, "FAIL")
        self.assertIn("Found 5 potential vulnerability patterns", summary)
        self.assertIn("A05 (Security Misconfiguration)", summary)
        self.assertIn("A03 (Injection)", summary)
        self.assertIn("A02 (Cryptographic Failures)", summary)
        self.assertIn("A06 (Vulnerable and Outdated Components)", summary)


if __name__ == '__main__':
    unittest.main()