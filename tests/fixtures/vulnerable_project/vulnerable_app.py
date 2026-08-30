# ⚠️  INTENTIONALLY VULNERABLE TEST FIXTURE
#
# This file exists ONLY to test BobGuard's security detection rules.
# It contains fake, placeholder values — NOT real credentials.
# Do NOT copy any patterns from this file into production code.
# Do NOT use these keys/tokens anywhere outside this test fixture.
#
# All values are clearly fake and are used only to verify that
# BobGuard correctly identifies security issues.

# ── Rule: hardcoded_secret ────────────────────────────────────────────────────

API_KEY = "TEST_ONLY_FAKE_KEY_abc123"
SECRET_KEY = "TEST_ONLY_FAKE_SECRET_xyz789"
PASSWORD = "TEST_ONLY_FAKE_PASSWORD_do_not_use"
TOKEN = "TEST_ONLY_FAKE_TOKEN_aaaabbbbcccc"
DATABASE_PASSWORD = "TEST_ONLY_FAKE_DB_PASS_1234"

# ── Rule: dangerous_exec ──────────────────────────────────────────────────────
import os
import subprocess


def run_dangerous_command(user_input: str) -> None:
    """UNSAFE — uses os.system which is vulnerable to injection."""
    os.system(f"echo {user_input}")


def run_with_shell(cmd: str) -> None:
    """UNSAFE — subprocess with shell=True."""
    subprocess.run(cmd, shell=True)


# ── Rule: unsafe_debug_config ─────────────────────────────────────────────────
DEBUG = True

# ── Normal code (should not trigger any rules) ────────────────────────────────

def safe_function(name: str) -> str:
    """This function is safe and should produce no findings."""
    return f"Hello, {name}!"
