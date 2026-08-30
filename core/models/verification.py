"""
VerificationResult — outcome of verifying a remediation.

Verification is PASSED only when BOTH conditions hold:
  1. tests_passed is True
  2. rescan_passed is True  (the original finding no longer appears)

If either condition fails, the status is FAILED.
"""

from __future__ import annotations

from enum import Enum
from typing import List

from pydantic import BaseModel, Field


class VerificationStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"


class VerificationResult(BaseModel):
    """
    The outcome of running tests and a security re-scan after a remediation.

    Invariant:
        status == PASSED  ⟺  tests_passed == True AND rescan_passed == True
    """

    tests_passed: bool = Field(
        ..., description="True if all tests passed after remediation"
    )
    rescan_passed: bool = Field(
        ..., description="True if the original finding no longer appears in the re-scan"
    )
    status: VerificationStatus = Field(
        ..., description="Overall verification status"
    )
    details: List[str] = Field(
        default_factory=list,
        description="Human-readable details or failure messages",
    )

    model_config = {"frozen": True}

    @classmethod
    def build(
        cls,
        tests_passed: bool,
        rescan_passed: bool,
        details: List[str] | None = None,
    ) -> "VerificationResult":
        """Factory that derives status from the two boolean conditions."""
        status = (
            VerificationStatus.PASSED
            if (tests_passed and rescan_passed)
            else VerificationStatus.FAILED
        )
        return cls(
            tests_passed=tests_passed,
            rescan_passed=rescan_passed,
            status=status,
            details=details or [],
        )
