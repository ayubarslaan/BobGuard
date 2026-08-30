# ⚠️ INTENTIONALLY VULNERABLE TEST FIXTURE
#
# This directory contains deliberately insecure code used ONLY for testing
# BobGuard's security analysis pipeline.
#
# Contents:
#   vulnerable_app.py  — hardcoded secrets, os.system(), subprocess(shell=True), DEBUG=True
#   config.py          — DEBUG=True, plaintext HTTP URLs
#
# All credential values are FAKE placeholders (e.g. "TEST_ONLY_FAKE_KEY_abc123").
# No real credentials, tokens, or keys exist here.
#
# Purpose:
#   These files allow BobGuard's tests to verify that the Security Agent
#   correctly detects security issues without requiring a real vulnerable project.
