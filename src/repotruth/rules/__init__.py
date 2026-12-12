"""Rule engine: modular rules, a registry and a runner."""

from repotruth.rules.base import Rule
from repotruth.rules.registry import all_rules, get_rule, run_rules

__all__ = ["Rule", "all_rules", "get_rule", "run_rules"]
