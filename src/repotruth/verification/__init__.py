"""Opt-in documented-command verification subsystem."""

from repotruth.verification.commands import Risk, VerifiableCommand, classify_command
from repotruth.verification.verify import VERIFICATION_RULE, verify_commands

__all__ = ["VERIFICATION_RULE", "Risk", "VerifiableCommand", "classify_command", "verify_commands"]
