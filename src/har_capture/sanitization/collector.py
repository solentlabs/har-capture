"""Collector for tracking redactions during sanitization.

This module provides the RedactionCollector class which collects auto-redactions
and flagged values during the sanitization process.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from har_capture.sanitization.report import (
    ConfidenceLevel,
    FlaggedValue,
    SanitizationReport,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from har_capture.patterns.hasher import Hasher

# A value shorter than this is never offered for review: it identifies no one,
# and the review replaces a value everywhere it occurs, so redacting `1` or
# `OK` would rewrite every IP address and status text in the file. Across the
# CMM fleet (0.13.0) all 66 such offers were `OK` under `LoginResult` and `1`
# under `login`.
_MIN_OFFERED_LENGTH = 3

_CONFIDENCE_RANK = {ConfidenceLevel.LOW: 0, ConfidenceLevel.MEDIUM: 1, ConfidenceLevel.HIGH: 2}

# Ends the reason of an item every copy of which, anywhere in the capture,
# sits in a comment: a firmware sample, as far as the fleet shows, so the
# reviewer can set it aside at a glance. It is still offered (ADR-12: an
# uncertain value is the user's call).
COMMENTED_ONLY_REASON = " (only in commented-out script)"


@dataclass
class RedactionCollector:
    """Collects redactions and flagged values during sanitization.

    This class is threaded through the sanitization call chain to:
    1. Provide a single hasher instance for consistent hashing
    2. Track counts of auto-redacted values by category
    3. Collect suspicious values for user review (with deduplication)

    Note:
        Not thread-safe. Create a separate instance per sanitization pass.

    Attributes:
        hasher: The Hasher instance for generating redaction placeholders
        auto_redacted_counts: Counts by category for auto-redacted values
        flagged: List of values flagged for user review
        redacted_values: Original value -> placeholder, for Pass 1b propagation
        cookie_values: Raw values redacted as cookie data, for the header-echo sweep
        serial_values: Redacted values recognized as device serials (shorter sweep floor)
        review_categories: Redacted network name or passphrase -> the review
            category a copy of it that survives Pass 1b is flagged under
        _flag_index: Flagged value -> its entry (for deduplication)
        _flag_created, _flag_touched: Flagged value -> the flag call that
            created it, and the latest that counted it (see ``flag_mark``)
        commented_flags: Values flagged at least once in a comment, which the
            whole-capture check (``label_commented_only``) considers
    """

    hasher: Hasher
    auto_redacted_counts: dict[str, int] = field(default_factory=dict)
    flagged: list[FlaggedValue] = field(default_factory=list)
    redacted_values: dict[str, str] = field(default_factory=dict, repr=False)
    cookie_values: set[str] = field(default_factory=set, repr=False)
    serial_values: set[str] = field(default_factory=set, repr=False)
    review_categories: dict[str, str] = field(default_factory=dict, repr=False)
    _flag_index: dict[str, FlaggedValue] = field(default_factory=dict, repr=False)
    _flag_created: dict[str, int] = field(default_factory=dict, repr=False)
    _flag_touched: dict[str, int] = field(default_factory=dict, repr=False)
    commented_flags: set[str] = field(default_factory=set, repr=False)
    _flag_calls: int = field(default=0, repr=False)
    _flags_muted: bool = field(default=False, repr=False)

    @contextmanager
    def flags_muted(self) -> Iterator[None]:
        """Discard flags raised inside the block; redactions are still recorded.

        For text the review cannot reach: inside a base64-wrapped payload a
        value is stored encoded, so Pass 2's find-and-replace on the HAR's
        text would never find it, and offering it for review would promise a
        redaction that cannot happen.
        """
        previous, self._flags_muted = self._flags_muted, True
        try:
            yield
        finally:
            self._flags_muted = previous

    @property
    def accepts_flags(self) -> bool:
        """False inside ``flags_muted``: a value offered for review there would be discarded."""
        return not self._flags_muted

    def flag_mark(self) -> int:
        """A mark for ``flag_value``'s ``supersede_since``: flags raised after it carry a later call number."""
        return self._flag_calls

    def record_redacted_value(
        self, original: str, placeholder: str, *, serial: bool = False, review_as: str | None = None
    ) -> None:
        """Remember which placeholder an auto-redacted value was given.

        Feeds the Pass 1b propagation sweep. The first surface to redact a
        value wins, so the same secret keeps one placeholder everywhere.

        Args:
            original: The pre-redaction value
            placeholder: The placeholder that replaced it
            serial: The value was recognized as a device serial, so the sweep
                accepts it at a shorter length than other values
            review_as: The review category (``wifi_ssid``, ``password``) for a
                network name or passphrase: a copy the sweep leaves in the
                file is flagged under it (``flag_surviving_copy``)
        """
        if original and serial:
            self.serial_values.add(original)
        if original and review_as:
            self.review_categories.setdefault(original, review_as)
        if original and original not in self.redacted_values:
            self.redacted_values[original] = placeholder

    def record_auto_redaction(self, category: str) -> None:
        """Record that a value was auto-redacted.

        Args:
            category: The category of the redacted value (e.g., "mac_address", "password")
        """
        self.auto_redacted_counts[category] = self.auto_redacted_counts.get(category, 0) + 1

    def flag_value(
        self,
        value: str,
        category: str,
        confidence: ConfidenceLevel,
        context: str,
        reason: str,
        *,
        supersede_since: int | None = None,
        commented: bool = False,
    ) -> None:
        """Flag a suspicious value for user review.

        If the value has already been flagged, increments the occurrence count
        instead of creating a duplicate entry.

        Args:
            value: The suspicious value
            category: Category of the value (e.g., "wifi_ssid", "device_name")
            confidence: Confidence level that this is PII
            context: Surrounding text for user review
            reason: Why this value was flagged
            supersede_since: A ``flag_mark`` taken before a field's value was
                traversed, for the flag on that whole value. A narrower pass
                may already have flagged the same text inside it (a username
                that is exactly a phone number): that is the same occurrence,
                so it is not counted twice, and a flag the traversal created
                takes this category, context and reason, its confidence never
                lowered. Another occurrence counts once more, and relabels the
                item only when it is more confident.
            commented: This occurrence sits in a comment, which makes the
                value a candidate for ``label_commented_only``.
        """
        if self._flags_muted or len(value.strip()) < _MIN_OFFERED_LENGTH:
            return
        call = self._flag_calls
        self._flag_calls += 1
        existing = self._flag_index.get(value)
        if existing is None:
            entry = FlaggedValue(
                original_value=value,
                category=category,
                confidence=confidence,
                context=context,
                reason=reason,
            )
            self.flagged.append(entry)
            self._flag_index[value] = entry
            self._flag_created[value] = call
        elif supersede_since is not None and self._flag_touched[value] >= supersede_since:
            if self._flag_created[value] >= supersede_since:
                existing.category, existing.context, existing.reason = category, context, reason
                if _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[existing.confidence]:
                    existing.confidence = confidence
        else:
            # The same value found again. The item takes the label of its
            # most confident occurrence, whatever the entry order: an API key
            # seen first as a username is still offered as an API key.
            existing.occurrences += 1
            if _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[existing.confidence]:
                existing.category, existing.confidence = category, confidence
                existing.context, existing.reason = context, reason
        self._flag_touched[value] = call
        if commented:
            self.commented_flags.add(value)

    def label_commented_only(self, values: set[str]) -> None:
        """End each flagged item's reason with ``COMMENTED_ONLY_REASON`` for ``values``.

        Args:
            values: Flagged values every copy of which sits in a comment
        """
        for value in values:
            entry = self._flag_index.get(value)
            if entry is not None and not entry.reason.endswith(COMMENTED_ONLY_REASON):
                entry.reason += COMMENTED_ONLY_REASON

    def flag_surviving_copy(self, value: str, context: str, reason: str, occurrences: int) -> None:
        """Offer for review a value redacted elsewhere whose remaining copies no rule matched.

        The value is known to be personal data, but whether the same text
        elsewhere is that value or a coincidence is the user's call, so the
        item is offered at medium confidence. Its category is the value's
        ``review_categories`` entry, which gives a confirmed redaction the
        placeholder the value already has. An item a heuristic raised for the
        same text is relabeled, its confidence never lowered, not duplicated.

        Args:
            value: The pre-redaction value still present in the file
            context: Text around one remaining copy
            reason: Why it is offered
            occurrences: How many copies remain
        """
        category = self.review_categories[value]
        existing = self._flag_index.get(value)
        if existing is None:
            self.flag_value(value, category, ConfidenceLevel.MEDIUM, context, reason)
            existing = self._flag_index.get(value)
            if existing is None:
                return
        else:
            existing.category, existing.reason = category, reason
            if _CONFIDENCE_RANK[existing.confidence] < _CONFIDENCE_RANK[ConfidenceLevel.MEDIUM]:
                existing.confidence = ConfidenceLevel.MEDIUM
        existing.occurrences = occurrences

    def drop_flagged(self, values: set[str]) -> int:
        """Remove flagged entries for values that no longer occur in the HAR.

        Used after Pass 1b propagation: a value that was replaced everywhere
        leaves the user a review decision that cannot change the output.

        Args:
            values: Original values to withdraw from the review queue

        Returns:
            Number of flagged entries removed
        """
        before = len(self.flagged)
        self.flagged = [f for f in self.flagged if f.original_value not in values]
        for value in values:
            self._flag_index.pop(value, None)
            self._flag_created.pop(value, None)
            self._flag_touched.pop(value, None)
        return before - len(self.flagged)

    def to_report(self, input_file: str, output_file: str, salt: str) -> SanitizationReport:
        """Create a SanitizationReport from the collected data.

        Args:
            input_file: Path to the input HAR file
            output_file: Path to the output (sanitized) HAR file
            salt: Salt used for hashing

        Returns:
            A SanitizationReport containing all collected data
        """
        return SanitizationReport(
            input_file=input_file,
            output_file=output_file,
            salt=salt,
            auto_redacted_counts=dict(self.auto_redacted_counts),
            flagged=list(self.flagged),
        )
