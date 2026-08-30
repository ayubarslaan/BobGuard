# ⚠️  INTENTIONALLY VULNERABLE TEST FIXTURE — configuration file
#
# This file exists ONLY to test BobGuard's security detection rules.
# All values are clearly fake. Do NOT use in production.

# Rule: unsafe_debug_config
DEBUG = True

# Rule: unsafe_http_endpoint
API_BASE_URL = "http://api.example.com/v1"
CALLBACK_URL = "http://service.example.com/callback"

# Normal safe config (no findings expected)
APP_NAME = "vulnerable_project_fixture"
MAX_RETRIES = 3
