import re
import os
from collections import defaultdict
from packaging.version import parse as parse_version
# No need to import logging/configparser/toml for this basic simulated check

# --- CONSTANTS AND REGEX COMPILATION ---

# A05: Security Misconfiguration
WEAK_SECRET_KEYS = [
    "super-secret-key",
    "password",
    "secret",
    "12345678",
    "changeit"
]
DEBUG_MODE_PATTERN = re.compile(r'(app\.run\(.*debug\s*=\s*True|DEBUG\s*=\s*True)', re.IGNORECASE)
SECRET_KEY_PATTERN = re.compile(r'(SECRET_KEY\s*=\s*["\'](.*?)["\'])', re.IGNORECASE)

# A03: Injection (SQL, Command Injection)
# FIXED: Refined to detect f-strings, plus signs (+), or format() or the % operator being used anywhere inside the execute() call's arguments.
SQL_INJECTION_PATTERN = re.compile(r'(db\.execute|cursor\.execute|session\.execute)\s*\(.*?(f["\']|\+|str\.format|\%)', re.IGNORECASE | re.DOTALL)
COMMAND_INJECTION_PATTERN = re.compile(r'os\.system\(|subprocess\.run\(.*shell=True|shlex\.split\(.*user_input', re.IGNORECASE)

# A01: Broken Access Control (Heuristic: routes without auth check)
# Looks for routes followed immediately by a function definition without common auth decorators
UNPROTECTED_ROUTE_PATTERN = re.compile(r'@(app|router|bp)\.route\s*\(.*?\)\s*(\n\s*)*def\s+\w+\s*\(', re.IGNORECASE)
AUTH_DECORATORS = re.compile(r'@(login_required|permission_required|jwt_required|auth_required)', re.IGNORECASE)

# A10: Server-Side Request Forgery (SSRF)
# FIXED: Escaping the backslash before 'u' in urllib to prevent Unicode error.
SSRF_PATTERN = re.compile(r'requests\.(get|post|put|delete|head|request)\(|\s*urllib\.request\.urlopen\(|httpx\.(get|post|request)\(', re.IGNORECASE)

# A02: Cryptographic Failures
WEAK_HASH_PATTERN = re.compile(r'hashlib\.(md5|sha1)\(', re.IGNORECASE)
# FIXED: Broadened to detect common sensitive variable names assigned to any non-empty string literal.
HARDCODED_CREDENTIALS_PATTERN = re.compile(r'(api_key|password|secret|token|credentials|db_user|db_pass)\s*=\s*[\'"].+?[\'"]', re.IGNORECASE)

# A07: Identification and Authentication Failures
INSECURE_JWT_PATTERN = re.compile(r'jwt\.decode\(.*?verify\s*=\s*False', re.IGNORECASE)

# A09: Security Logging and Monitoring Failures
# FIXED: Broadened to detect sensitive keywords anywhere inside the print/logging function's arguments.
SENSITIVE_DATA_LOGGING_PATTERN = re.compile(r'(print|logging\.(info|debug|warning))\s*\(.*?(password|pwd|secret|token|key|api_key|credentials).*?\)', re.IGNORECASE | re.DOTALL)

# A06: Vulnerable and Outdated Components (Simulated Check)
# Key: package name, Value: First SAFE version (anything < this version is vulnerable)


##TODO: IMPLEMENT THE SAFE PACKAGES LIST FROM Google's safe package list through a GRPC CALL with API KEY
## SOURCE : https://cloud.google.com/assured-open-source-software/docs/supported-packages#python
VULNERABLE_PACKAGES = {
    "requests": "2.29.0",
    "jinja2": "3.1.2",
    "django": "4.2.0",
    "flask": "2.3.0",
}

# --- CHECK FUNCTIONS ---

def check_security_misconfiguration_a05(filepath, content, findings):
    """A05: Security Misconfiguration - Check for debug mode and weak secret keys."""
    if DEBUG_MODE_PATTERN.search(content):
        findings['A05'].append(f" 🛑 Misconfiguration (A05): Debug/Development mode found in {filepath}. This should be disabled in production.")

    for key in WEAK_SECRET_KEYS:
        if key in content:
            # Check for direct assignment of a weak key
            if re.search(f'SECRET_KEY\\s*=\\s*["\']{re.escape(key)}["\']', content, re.IGNORECASE):
                findings['A05'].append(f" 🚨 Misconfiguration (A05): Weak Secret Key found (e.g., '{key}') in {filepath}. Use a long, random key.")

def check_injection_a03(filepath, content, findings):
    """A03: Injection - Check for raw SQL formatting and OS command injection."""
    if SQL_INJECTION_PATTERN.search(content):
        findings['A03'].append(
            f" 💥 SQL Injection Risk (A03): Raw SQL formatting or f-string found in {filepath}. "
            "Use prepared statements/query parameters."
        )

    if COMMAND_INJECTION_PATTERN.search(content):
        findings['A03'].append(
            f" 💥 Command Injection Risk (A03): os.system or subprocess with shell=True found in {filepath}. "
            "Avoid user input in shell commands."
        )

def check_broken_access_control_a01(filepath, content, findings):
    """
    A01: Broken Access Control - Heuristic check for routes that are not protected
    by common authentication decorators.
    """
    if AUTH_DECORATORS.search(content):
        # If any auth decorators are present, assume the developer is using auth,
        # so we skip the general heuristic unless a clear unprotected route is found.
        return

    # Look for a common route pattern (Flask/FastAPI)
    for match in UNPROTECTED_ROUTE_PATTERN.finditer(content):
        # We need more context to be sure, but this is a high-confidence heuristic.
        findings['A01'].append(f" 🔑 Potential A01 Risk: Found route definition without obvious authentication decorator near: '{match.group(0).strip()}' in {filepath}. Check if access control is properly enforced.")
        # Only report once per file for this heuristic
        return

def check_ssrf_a10(filepath, content, findings):
    """A10: Server-Side Request Forgery - Check for external request functions."""
    for pattern_re in [SSRF_PATTERN]:
        if pattern_re.search(content):
            # The backslashes in the regex pattern are correctly escaped for output here.
            clean_pattern = pattern_re.pattern.replace('\\(', '(').replace('\\)', ')')
            findings['A10'].append(f" ⚠️ Potential SSRF Risk: Found external request function '{clean_pattern}' in {filepath}. Ensure the URL is fully validated and not user-controlled.")

def check_crypto_failures_a02(filepath, content, findings):
    """A02: Cryptographic Failures - Check for weak hashing and hardcoded credentials."""
    if WEAK_HASH_PATTERN.search(content):
        findings['A02'].append(f" 🚫 Cryptography (A02): Insecure Hashing (MD5/SHA1) found in {filepath}. Use modern, salted algorithms like Argon2 or bcrypt.")

    if HARDCODED_CREDENTIALS_PATTERN.search(content):
        findings['A02'].append(f" 🚫 Cryptography (A02): Hardcoded Credential pattern found in {filepath}. Use environment variables or a secure secret management system.")

def check_auth_failures_a07(filepath, content, findings):
    """A07: Identification and Authentication Failures - Check for insecure JWT practices."""
    if INSECURE_JWT_PATTERN.search(content):
        findings['A07'].append(f" 🔒 Insecure Auth (A07): JWT decode with 'verify=False' found in {filepath}. This allows unverified tokens and must be disabled.")

def check_logging_failures_a09(filepath, content, findings):
    """A09: Security Logging and Monitoring Failures - Check for sensitive data logging."""
    if SENSITIVE_DATA_LOGGING_PATTERN.search(content):
        findings['A09'].append(f" 📝 Sensitive Data Logging (A09): Found password/token logging via print/logging in {filepath}. Redact sensitive information before logging.")

def check_vulnerable_components_a06(root_dir, findings):
    """A06: Vulnerable and Outdated Components - Check requirements.txt for outdated packages."""
    req_path = os.path.join(root_dir, 'requirements.txt')
    if not os.path.exists(req_path):
        return

    try:
        with open(req_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except Exception as e:
        findings['A06'].append(f" 🛑 A06 Error: Could not read requirements.txt. Error: {e}")
        return

    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue

        # Extract package name and version constraint
        match = re.match(r'([a-zA-Z0-9_-]+)([=><!~]+)([0-9a-zA-Z.]+)', line)
        if match:
            pkg_name, operator, version_str = match.groups()
        else:
            # Handle cases like 'package-name' or 'package-name>=version'
            # We focus on pinned (==) or constrained (<) versions for high confidence
            continue

        pkg_name = pkg_name.lower()
        if pkg_name in VULNERABLE_PACKAGES:
            safe_version_str = VULNERABLE_PACKAGES[pkg_name]
            safe_version = parse_version(safe_version_str)
            current_version = parse_version(version_str)

            # Check for CRITICAL Vulnerability (pinned to an old, unsafe version)
            if operator == '==' and current_version < safe_version:
                findings['A06'].append(f" 🚩 CRITICAL: Dependency update required. Package '{pkg_name}' pinned to **{current_version}** in requirements.txt. Known safe version is **>={safe_version_str}**.")
            
            # Check for Pinned Dependency (Warning)
            elif operator == '==':
                 findings['A06'].append(f" ⚠️ Pinned Dependency (A06): Package '{pkg_name}' is pinned to an exact version ({current_version}) in requirements.txt. Consider using a constraint (like `>=`) to allow security patches.")

            # Check for Vulnerability in constraint (e.g., < 3.1.0 where 3.1.2 is safe)
            elif operator in ('<', '<=') and current_version <= safe_version:
                 findings['A06'].append(f" 🚩 CRITICAL: Dependency constraint for '{pkg_name}' ({operator}{current_version}) explicitly allows the insecure version **< {safe_version_str}** in requirements.txt. Adjust the constraint.")


# --- MAIN SCANNER LOGIC ---

def run_owasp_scan(root_dir):
    """
    Traverses the directory and runs all OWASP checks.
    Returns status ('PASS'/'FAIL') and a summary string.
    """
    findings = defaultdict(list)
    file_count = 0

    # 1. Run A06 check first, as it operates on a file in the root directory (requirements.txt)
    check_vulnerable_components_a06(root_dir, findings)

    # 2. Traverse files for code analysis
    for subdir, _, files in os.walk(root_dir):
        for file in files:
            if file.endswith(('.py', '.json', '.txt', '.toml', '.md')) and file not in ('requirements.txt', 'pyproject.toml'):
                filepath = os.path.join(subdir, file)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        content = f.read()
                except Exception:
                    continue # Skip unreadable files

                file_count += 1
                
                # Run all other checks on the file content
                check_security_misconfiguration_a05(filepath, content, findings)
                check_injection_a03(filepath, content, findings)
                check_broken_access_control_a01(filepath, content, findings)
                check_ssrf_a10(filepath, content, findings)
                check_crypto_failures_a02(filepath, content, findings)
                check_auth_failures_a07(filepath, content, findings)
                check_logging_failures_a09(filepath, content, findings)


    # 3. Generate Report
    if not findings:
        return "PASS", f"✅ Scan complete. Analyzed {file_count} files. No OWASP Top 10 high-confidence patterns found."

    total_findings = sum(len(v) for v in findings.values())
    status = "FAIL"
    
    summary = f"🚨 Scan complete. Found {total_findings} potential vulnerability patterns across the project:\n"
    
    mapping = {
        'A01': 'Broken Access Control',
        'A02': 'Cryptographic Failures',
        'A03': 'Injection',
        'A05': 'Security Misconfiguration',
        'A06': 'Vulnerable and Outdated Components',
        'A07': 'Identification and Authentication Failures',
        'A09': 'Security Logging and Monitoring Failures',
        'A10': 'Server-Side Request Forgery (SSRF)',
    }

    sorted_keys = sorted(findings.keys())

    for key in sorted_keys:
        title = mapping.get(key, 'Unknown')
        summary += f"\n### {key} ({title}) - {len(findings[key])} Findings\n"
        for finding in findings[key]:
            # Clean up the path output for presentation
            clean_finding = finding.replace(root_dir + os.sep, '')
            summary += f"- {clean_finding.strip()}\n"

    return status, summary
