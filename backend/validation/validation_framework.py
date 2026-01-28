"""Minimal validation framework for evidence-based scoring and rule running.

Provider-agnostic; no external calls. Ready for later LLM validation loops.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class EvidenceItem:
    """A single piece of evidence supporting or contradicting a claim."""

    source: str
    excerpt: str
    supports_result: bool = True


@dataclass
class ValidationResult:
    """Result of running one or more validation rules."""

    passed: bool
    score: float  # 0.0–1.0 confidence
    evidence: List[EvidenceItem] = field(default_factory=list)
    message: Optional[str] = None


class Validator(ABC):
    """Base class for a single validation rule."""

    @abstractmethod
    def validate(self, content: str) -> ValidationResult:
        """Run this validator on content and return a result."""
        pass


class ValidationEngine:
    """Runs a set of validators and produces an aggregated confidence score."""

    def __init__(self, validators: Optional[List[Validator]] = None):
        self.validators = validators or []

    def add_validator(self, validator: Validator) -> None:
        self.validators.append(validator)

    def run(self, content: str) -> ValidationResult:
        """Run all validators, aggregate evidence, and compute overall confidence."""
        all_evidence: List[EvidenceItem] = []
        passed_count = 0
        total_score = 0.0

        for v in self.validators:
            result = v.validate(content)
            all_evidence.extend(result.evidence)
            if result.passed:
                passed_count += 1
            total_score += result.score

        n = len(self.validators)
        if n == 0:
            return ValidationResult(
                passed=True,
                score=1.0,
                evidence=all_evidence,
                message="No validators configured",
            )

        passed = passed_count == n
        agg_score = total_score / n
        return ValidationResult(
            passed=passed,
            score=min(1.0, max(0.0, agg_score)),
            evidence=all_evidence,
            message=None if passed else f"{n - passed_count}/{n} validators failed",
        )
