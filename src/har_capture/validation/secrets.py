"""Validate HAR files for potential secrets/PII before committing.

Scans HAR files for:
- Sensitive headers (Authorization, Cookie, Set-Cookie with real values)
- Sensitive form fields (password, token, credential, etc.)
- MAC addresses (non-anonymized)
- Serial numbers
- Real IP addresses (non-private)
- Vendor-format serial numbers in delimited content (shared detectors with
  the sanitizer, so the two tools agree on what counts as a serial)

This module has ZERO third-party dependencies (stdlib + har_capture only).
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from har_capture.patterns import load_sensitive_patterns, recorded_stand_ins, stand_ins_scope
from har_capture.patterns.loader import (
    VENDOR_SERIAL_TOKEN_RE,
    compile_detectors,
    high_confidence_serial_detectors,
    match_vendor_serial,
)
from har_capture.patterns.redaction import (
    CERTIFICATE_NAME_FIELDS,
    JSON_MAX_DEPTH,
    KNOWN_AUTH_SCHEMES,
    MAC_RE,
    SET_COOKIE_HEADERS,
    URL_VALUED_HEADERS,
    annotated_url_credential_entries,
    certificate_name_macs,
    cookie_segment_actions,
    credential_value_action,
    decode_base64_payload,
    decode_transport_body,
    find_query_credential,
    find_query_payload,
    ipv6_host_spans,
    is_base64_credential,
    is_base64_decodable_text,
    is_blank_query_value,
    is_constant_mac,
    is_dash_glued_version,
    is_fully_redacted,
    is_mac_placeholder,
    is_protocol_keyword,
    iter_json_strings,
    json_members,
    keeps_static_addresses,
    mime_kind,
    parse_json_container,
    parse_xml,
    query_param_segment,
    route_body,
    split_url_password,
    unredacted_identity,
    url_query,
)
from har_capture.patterns.redaction import (
    is_redacted as check_if_redacted,
)
from har_capture.sanitization.har import check_har_types
from har_capture.sanitization.html import (
    MAC_GROUP,
    SERIAL_LABEL_HINT_RE,
    SERIAL_LABEL_RE,
    SIBLING_PASSWORD_RE,
    SIBLING_SSID_RE,
    SSID_ATTRIBUTE_RE,
    is_structural_value_sensitive,
    is_valid_ip_address,
    iter_pipe_sink_values,
    iter_ssid_option_values,
    pattern_file_patterns,
)
from har_capture.validation.completeness import load_har
from har_capture.validation.provenance import (
    MIN_SANITIZER_VERSION,
    stale_sanitizer_version,
    unreviewed_flagged,
)

# Cookie attribute-only values (not actual session data)
MAC_PATTERN = MAC_RE

# Labeled serials: the sanitizer's own pattern (pass 2), so every labeled
# serial reported here is one a sanitize run removes.
SERIAL_PATTERNS: list[re.Pattern[str]] = [SERIAL_LABEL_RE]

# Public IP pattern (not private ranges)
IP_PATTERN = re.compile(r"(?<!\d\.)\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b(?!\.\d)")

# Factory-default usernames shipped fixed on device families. These carry no
# identifying content — flagging them turns the validate gate red on every
# healthy capture of that family (CM2500: three [ERROR] on `loginName: admin`),
# training contributors to ignore the gate. Suppression applies ONLY to
# flag-tier (identity) field matches; a default string in a password-named
# field is still a real credential leak and stays an error.
KNOWN_DEFAULT_USERNAMES: frozenset[str] = frozenset({"admin", "user"})


def _load_header_sets(
    custom_patterns: str | dict[str, Any] | None = None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Load the sanitizer's three sensitive-header sets, lowercased: full, cookie and scheme redact.

    Names are matched exactly, as the sanitizer matches them: a header whose
    name only contains one (``X-Cookie-Consent``) is not one the sanitizer
    rewrites, so it is not reported.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        The ``full_redact``, ``cookie_redact`` and ``scheme_redact`` names
    """
    headers = load_sensitive_patterns(custom_patterns).get("headers", {})
    return tuple(  # type: ignore[return-value]
        frozenset(str(name).lower() for name in headers.get(key, []))
        for key in ("full_redact", "cookie_redact", "scheme_redact")
    )


def _load_sensitive_fields(custom_patterns: str | dict[str, Any] | None = None) -> list[str]:
    """Load sensitive field patterns from patterns file.

    Pre-commit validation should warn about ALL sensitive patterns
    (both auto-redact and flag), not just auto-redact ones.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        List of sensitive field regex patterns
    """
    sensitive = load_sensitive_patterns(custom_patterns)
    fields = sensitive.get("fields", {})
    # Combine both tiers for validation — pre-commit should catch all sensitive fields
    patterns: list[str] = fields.get("auto_redact_patterns", []) + fields.get("flag_patterns", [])
    return patterns


_PIPE_SINK_REASONS = {
    # pragma: allowlist nextline secret
    "password": "Plaintext password in a pipe-delimited value the page writes into a password field",
    "answer": "Password-recovery answer in a pipe-delimited value the page writes into an answer field",
    "ssid": "Wi-Fi network name (SSID) in a pipe-delimited value the page writes into an SSID field",
    "device": "Device name in a pipe-delimited value the page writes into a Device Name column",
}


def _compile_serial_detectors(custom_patterns: str | dict[str, Any] | None = None) -> list[Any]:
    """Compile the high-confidence serial_number detectors for validation.

    These are the deterministic vendor serial formats (domain knowledge,
    loaded via ``--patterns``) that the sanitizer auto-redacts and validate
    reports as errors when found unredacted.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        Filtered CompiledDetector list (empty without domain patterns)
    """
    return high_confidence_serial_detectors(compile_detectors(load_sensitive_patterns(custom_patterns)))


def _compile_mac_group_patterns(custom_patterns: str | dict[str, Any] | None = None) -> list[re.Pattern[str]]:
    """The pattern file's patterns that spell a MAC in a layout of their own.

    A pattern whose regex names a ``mac`` group (``$001122334455``, from the
    network-device domain) is a MAC the sanitizer replaces in its own layout;
    validate reports an unredacted one like any other MAC.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        The compiled regexes (empty without domain patterns)
    """
    return [regex for _, regex, _ in pattern_file_patterns(custom_patterns) if MAC_GROUP in regex.groupindex]


def _compile_tel_patterns(custom_patterns: str | dict[str, Any] | None = None) -> list[re.Pattern[str]]:
    """The pattern file's ``tel_number`` pattern: the number of a ``tel:`` URI.

    The sanitizer's pass 0 replaces it; validate reports one left in place. A
    domain that leaves ``tel_number`` out of ``include_patterns`` leaves it
    out here too. Pattern files are cached by the loader, so this is cheap
    per body.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        The compiled regex, or none when the active patterns leave it out
    """
    return [regex for name, regex, _ in pattern_file_patterns(custom_patterns) if name == "tel_number"]


def _compile_sensitive_fields(custom_patterns: str | dict[str, Any] | None = None) -> list[re.Pattern[str]]:
    """Compile sensitive field patterns for efficient matching.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        List of compiled regex patterns (case-insensitive)
    """
    return [re.compile(p, re.IGNORECASE) for p in _load_sensitive_fields(custom_patterns)]


@dataclass(frozen=True)
class _FieldTiers:
    """Compiled field-name patterns split by tier — severity differs by tier.

    ``auto_redact`` names (password, token, secret, ...) assert a credential
    with certainty: an unredacted value is an **error**. ``flag`` names
    (username, login, domain, ...) assert identity-adjacent content the
    sanitizer itself only flags for review: an unredacted value is a
    **warning**, and a factory-default username is suppressed entirely
    (see ``KNOWN_DEFAULT_USERNAMES``).
    """

    auto_redact: tuple[re.Pattern[str], ...]
    flag: tuple[re.Pattern[str], ...]

    def all_patterns(self) -> tuple[re.Pattern[str], ...]:
        return self.auto_redact + self.flag


def _compile_field_tiers(custom_patterns: str | dict[str, Any] | None = None) -> _FieldTiers:
    """Compile the auto-redact and flag field-name tiers separately.

    Args:
        custom_patterns: Optional path to custom patterns file

    Returns:
        _FieldTiers with case-insensitive compiled patterns per tier
    """
    sensitive = load_sensitive_patterns(custom_patterns)
    fields = sensitive.get("fields", {})
    auto: list[str] = fields.get("auto_redact_patterns", [])
    flag: list[str] = fields.get("flag_patterns", [])
    return _FieldTiers(
        auto_redact=tuple(re.compile(p, re.IGNORECASE) for p in auto),
        flag=tuple(re.compile(p, re.IGNORECASE) for p in flag),
    )


@dataclass
class Finding:
    """A potential secret/PII finding.

    Attributes:
        severity: Finding severity ('error' or 'warning')
        location: Where in the HAR the finding was detected
        field: Name of the field containing the issue
        value: The suspicious value (truncated for display)
        reason: Human-readable explanation of why it was flagged
    """

    severity: str  # "error" or "warning"
    location: str  # Where in the HAR
    field: str  # Field name
    value: str  # The suspicious value (truncated)
    reason: str  # Why it's flagged


def is_redacted(value: str, custom_patterns: str | dict[str, Any] | None = None) -> bool:
    """Check if a value appears to be properly redacted.

    This function now delegates to the consolidated redaction module for
    consistent redaction checking across the codebase.

    Args:
        value: Value to check
        custom_patterns: Optional path to custom patterns file

    Returns:
        True if value appears to be redacted
    """
    return check_if_redacted(value, custom_patterns)


def is_cookie_attributes_only(value: str) -> bool:
    """Check if a Set-Cookie value holds only attributes (no cookie).

    True when every segment is a valid RFC 6265 attribute
    (``is_set_cookie_attribute``): ``Secure; HttpOnly``, ``Path=/; Max-Age=0``.
    ``Path=s3cr3t; HttpOnly`` is a cookie named ``Path``, and serialized
    metadata (``HttpOnly: true, Secure: true``) is not attribute syntax.

    Args:
        value: Set-Cookie value to check

    Returns:
        True if the value carries no cookie data
    """
    return all(action == "keep" for action in cookie_segment_actions(value, set_cookie=True))


def _cookie_header_data(value: str, *, set_cookie: bool) -> list[str]:
    """The cookie data in a cookie header, one entry per segment ``cookie_segment_actions`` marks as data."""
    data = []
    for segment, action in zip(
        value.split(";"), cookie_segment_actions(value, set_cookie=set_cookie), strict=True
    ):
        if action == "value":
            data.append(segment.partition("=")[2].strip())
        elif action == "token":
            data.append(segment.strip())
    return [item for item in data if item]


def _header_secret(name: str, value: str, header_sets: tuple[frozenset[str], ...]) -> list[str] | None:
    """The secret parts of a sensitive header as the sanitizer rewrites them; None for a header it leaves.

    A cookie header's data segments; for an Authorization-style header the
    credential after a recognized scheme, else the whole value; for any
    other sensitive header the whole value.
    """
    full, cookie, scheme = header_sets
    if name in cookie:
        return _cookie_header_data(value, set_cookie=name in SET_COOKIE_HEADERS)
    if name in scheme:
        parts = value.strip().split(None, 1)
        return [parts[1] if len(parts) == 2 and parts[0].lower() in KNOWN_AUTH_SCHEMES else value]
    if name in full:
        return [value]
    return None


def is_private_ip(ip: str) -> bool:
    """Check if an IP address is in a private range.

    Args:
        ip: IP address string

    Returns:
        True if IP is in a private range
    """
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False

    # Validate each octet is in valid range
    if not all(0 <= o <= 255 for o in octets):
        return False

    # Private ranges: 10.x.x.x, 172.16-31.x.x, 192.168.x.x, 127.x.x.x
    if octets[0] == 10:
        return True
    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return True
    if octets[0] == 192 and octets[1] == 168:
        return True
    if octets[0] == 127:
        return True
    # Also allow 0.0.0.0 (redacted)
    return all(o == 0 for o in octets)


def is_netmask(ip: str) -> bool:
    """Check if a dotted-quad value is a subnet mask, not a host address.

    Netmasks (255.255.255.0, 255.255.252.0, ...) appear throughout router
    status pages and carry no PII, but they pass the public-IP shape check.
    A valid netmask is a contiguous run of 1-bits followed by 0-bits.

    Args:
        ip: Dotted-quad string

    Returns:
        True if the value is a valid netmask (including 0.0.0.0 and
        255.255.255.255)
    """
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if not all(0 <= o <= 255 for o in octets):
        return False
    value = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
    # 1...10...0 form: the complement must be a contiguous low-bit run
    inverted = value ^ 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0


def truncate(value: str, max_len: int = 40) -> str:
    """Truncate a value for display.

    Args:
        value: Value to truncate
        max_len: Maximum length

    Returns:
        Truncated value
    """
    if len(value) <= max_len:
        return value
    return value[: max_len - 3] + "..."


def _check_query_param(
    segment: str,
    name: str,
    value: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None,
    field_tiers: _FieldTiers,
    seen: set[tuple[str, str]],
) -> None:
    """Report one query parameter.

    A credential in any shape is an error — the sanitizer removes every one,
    whichever rule it uses — and is reported as a credential, the more specific
    reason. Otherwise the parameter name is judged by the field tiers.
    ``seen`` suppresses a repeat of the same finding: the URL string and the
    ``queryString`` array are one query recorded twice.
    """
    # The sanitizer's decision order (_classify_query_param): a credential,
    # then a credential-named parameter, then a base64 payload — checked inside,
    # never flagged by name — and only then an identity-named parameter.
    credential = find_query_credential(segment)
    classified = None
    if credential is None and not is_blank_query_value(value) and not is_redacted(value, custom_patterns):
        classified = _classify_field_finding(name, value, field_tiers)
    payload = None
    if credential is None and (classified is None or classified[0] != "error"):
        payload = find_query_payload(segment)
        if payload is not None:
            classified = None

    if credential is not None:
        key: tuple[str, str] = ("credential", credential.credential)
        field = f"query param '{name}'" if credential.keyed else "query string"
        shape = (
            "in URL query parameter" if credential.keyed else "as bare or marker-prefixed URL query segment"
        )
        finding = Finding(
            severity="error",
            location=location,
            field=field,
            value=truncate(value if credential.keyed else segment),
            reason=f"Base64-encoded credential (user:pass) {shape}",
        )
    elif classified is not None:
        severity, matched = classified
        key = ("field", f"{name}={value}")
        finding = Finding(
            severity=severity,
            location=location,
            field=f"query param '{name}'",
            value=truncate(value),
            reason=f"Sensitive query parameter matching '{matched.pattern}'",
        )
    elif payload is not None:
        _check_query_payload(payload.text, name, location, findings, custom_patterns, field_tiers, seen)
        return
    else:
        return
    if key not in seen:
        seen.add(key)
        findings.append(finding)


def _payload_findings(
    text: str,
    name: str,
    location: str,
    custom_patterns: str | dict[str, Any] | None,
    field_tiers: _FieldTiers,
) -> list[Finding]:
    """Check inside a base64 JSON or URL payload, as the sanitizer sanitizes inside it.

    A JSON payload is checked like a JSON body, a URL payload like any URL.
    Only errors are kept: inside a payload Pass 1 is final, so an
    identity-style field there is never offered for review, and a warning
    about it would have no remedy.
    """
    inner: list[Finding] = []
    data = parse_json_container(text)
    if data is not None:
        path = f"'{name}' payload" if name else "payload"
        check_json_fields(data, location, inner, path, custom_patterns, _field_tiers=field_tiers)
    else:
        check_url(text, location, inner, custom_patterns, field_tiers=field_tiers)
    return [finding for finding in inner if finding.severity == "error"]


def _check_query_payload(
    text: str,
    name: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None,
    field_tiers: _FieldTiers,
    seen: set[tuple[str, str]],
) -> None:
    """Report the findings inside a query payload once per query.

    Findings are keyed by field and value, so the URL string and the
    ``queryString`` array — one payload recorded twice — report it once.
    """
    for finding in _payload_findings(text, name, location, custom_patterns, field_tiers):
        key = ("payload", f"{finding.field}={finding.value}")
        if key not in seen:
            seen.add(key)
            findings.append(finding)


def check_url(
    url: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
    *,
    field_tiers: _FieldTiers | None = None,
    seen: set[tuple[str, str]] | None = None,
) -> None:
    """Check a URL's query for credentials and sensitive parameters.

    Credentials use the sanitizer's own definition (``find_query_credential``)
    and field names its tiers, so an error reported here is one a sanitize run
    removes.

    Args:
        url: Full URL string (a request URL, or a URL-valued header)
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
        field_tiers: Pre-compiled field tiers (compiled on demand if omitted)
        seen: Findings already reported for the same request, to skip repeats
    """
    userinfo = split_url_password(url)
    if userinfo is not None and not is_redacted(userinfo[1], custom_patterns):
        findings.append(
            Finding(
                severity="error",
                location=location,
                field="URL userinfo",
                value=truncate(userinfo[1]),
                reason="Password in URL userinfo",
            )
        )
    query = url_query(url)
    if not query:
        return
    tiers = field_tiers if field_tiers is not None else _compile_field_tiers(custom_patterns)
    reported = seen if seen is not None else set()
    # Raw segments, not parse_qsl: it treats '=' as a key/value separator and
    # would strip base64 padding.
    for segment in query.split("&"):
        key, sep, raw_value = segment.partition("=")
        name = urllib.parse.unquote_plus(key)
        value = urllib.parse.unquote_plus(raw_value) if sep else ""
        _check_query_param(segment, name, value, location, findings, custom_patterns, tiers, reported)


def check_query_string(
    params: Any,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
    *,
    field_tiers: _FieldTiers | None = None,
    seen: set[tuple[str, str]] | None = None,
) -> None:
    """Check a HAR ``queryString`` array the way ``check_url`` checks the URL.

    The sanitizer rewrites this array independently of the URL string, so a
    file cleaned in one place and not the other must still be caught.

    Args:
        params: HAR ``queryString`` entries (already decoded by the query parser)
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
        field_tiers: Pre-compiled field tiers (compiled on demand if omitted)
        seen: Findings already reported for the same request, to skip repeats
    """
    if not isinstance(params, list):
        return
    tiers = field_tiers if field_tiers is not None else _compile_field_tiers(custom_patterns)
    reported = seen if seen is not None else set()
    for param in params:
        if isinstance(param, dict) and "name" in param:
            name, value = str(param["name"]), str(param.get("value", ""))
            _check_query_param(
                query_param_segment(param), name, value, location, findings, custom_patterns, tiers, reported
            )


def check_security_details(
    details: Any,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
) -> None:
    """Check an entry's TLS certificate names for a MAC (ADR-17).

    ``_securityDetails.subjectName`` and ``issuer`` are a device identity
    field: a MAC there in any layout (``certificate_name_macs``, shared with
    the sanitizer) is an error unless it is a MAC placeholder — recognized
    here, where the value is known to be a MAC — or allowlisted. A self-signed
    name is not reported: the sanitizer only offers it for review.

    Args:
        details: The entry's ``_securityDetails`` value
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional custom patterns for the allowlist check
    """
    if not isinstance(details, dict):
        return
    for field in CERTIFICATE_NAME_FIELDS:
        name = details.get(field)
        if not isinstance(name, str):
            continue
        for mac in dict.fromkeys(certificate_name_macs(name)):
            if not (is_mac_placeholder(mac) or check_if_redacted(mac, custom_patterns)):
                findings.append(
                    Finding(
                        severity="error",
                        location=location,
                        field=f"_securityDetails.{field}",
                        value=mac,
                        reason="MAC address in a TLS certificate name",
                    )
                )


def check_headers(
    headers: list[dict[str, str]],
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
) -> None:
    """Check headers for sensitive values.

    Args:
        headers: List of header dicts
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
    """
    header_sets = _load_header_sets(custom_patterns)

    for header in headers:
        name = str(header.get("name", "")).lower()
        value = header.get("value", "")
        if not isinstance(value, str) or not value:
            continue
        # Each secret part is checked on its own, so a placeholder in one
        # cookie or before a credential's tail no longer clears the header.
        secrets = _header_secret(name, value, header_sets)
        if secrets and any(not is_fully_redacted(secret, custom_patterns) for secret in secrets):
            findings.append(
                Finding(
                    severity="error",
                    location=location,
                    field=header.get("name", ""),
                    value=truncate(value),
                    reason=f"Sensitive header '{name}' with non-redacted value",
                )
            )


def _classify_field_finding(
    name: str,
    value: str,
    tiers: _FieldTiers,
) -> tuple[str, re.Pattern[str]] | None:
    """Classify a field name/value against the two field tiers.

    Returns ``(severity, matched_pattern)``, or ``None`` when no finding
    should be reported. Auto-redact-tier names are errors; flag-tier names
    are warnings; a flag-tier name whose value is a factory-default username
    is suppressed (see ``KNOWN_DEFAULT_USERNAMES``).
    """
    matched = next((p for p in tiers.auto_redact if p.search(name)), None)
    if matched:
        if is_protocol_keyword(value):
            return None
        return ("error", matched)
    matched = next((p for p in tiers.flag if p.search(name)), None)
    if matched:
        if value.strip().lower() in KNOWN_DEFAULT_USERNAMES:
            return None
        return ("warning", matched)
    return None


def _check_form_params(
    pairs: list[tuple[str, str]],
    location: str,
    findings: list[Finding],
    field_tiers: _FieldTiers,
    custom_patterns: str | dict[str, Any] | None = None,
) -> None:
    """Check form name/value pairs for sensitive fields and encoded credentials.

    Credential-named fields (auto-redact tier) with unredacted values are
    errors; identity-named fields (flag tier) are warnings, with
    factory-default usernames suppressed. In a login-shaped form (any field
    name matches a sensitive pattern), a base64-decodable value in an
    unrecognized field is a warning — the backstop for vendor credential
    fields the patterns don't know yet (the Sercomm/Hitron ``pws`` class).

    Args:
        pairs: Form (name, value) pairs
        location: Location string for findings
        findings: List to append findings to
        field_tiers: Pre-compiled field patterns split by tier
        custom_patterns: Optional path to custom patterns file
    """
    all_patterns = field_tiers.all_patterns()
    login_shaped = any(any(p.search(name) for p in all_patterns) for name, _ in pairs)

    for name, value in pairs:
        if not value or is_redacted(value, custom_patterns):
            continue

        # The sanitizer's order: a credential-named field, then a base64
        # payload (checked inside), then an identity-named field.
        classified = _classify_field_finding(name, value, field_tiers)
        payload = find_query_payload(value) if classified is None or classified[0] != "error" else None
        if payload is not None and not payload.prefix.strip("?"):
            findings.extend(_payload_findings(payload.text, name, location, custom_patterns, field_tiers))
        elif classified is not None:
            severity, matched = classified
            findings.append(
                Finding(
                    severity=severity,
                    location=location,
                    field=name,
                    value=truncate(value),
                    reason=f"Sensitive form field matching '{matched.pattern}'",
                )
            )
        elif (
            not any(p.search(name) for p in all_patterns) and login_shaped and is_base64_decodable_text(value)
        ):
            findings.append(
                Finding(
                    severity="warning",
                    location=location,
                    field=name,
                    value=truncate(value),
                    reason="Base64-decodable value in unrecognized field of a login-shaped form POST",
                )
            )


def check_post_data(
    post_data: dict[str, Any] | None,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
) -> None:
    """Check POST data for sensitive fields.

    Args:
        post_data: POST data dict
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
    """
    if not post_data:
        return

    field_tiers = _compile_field_tiers(custom_patterns)

    # Check params (form data)
    params = post_data.get("params", [])
    pairs = [(param.get("name", ""), param.get("value", "")) for param in params]
    _check_form_params(pairs, location, findings, field_tiers, custom_patterns)

    # Check text (raw body — form-urlencoded, JSON, or XML)
    text = post_data.get("text", "")
    # The whole-string form: `is_redacted` matches its allowlist families
    # with `re.search`, so a `#000000` anywhere in a body would skip it.
    if text and not is_fully_redacted(text, custom_patterns):
        mime_type = post_data.get("mimeType", "")
        # JSON by content first, whatever the type, as the sanitizer reads it.
        json_data = parse_json_container(text)
        if json_data is not None:
            check_json_fields(json_data, location + " (body)", findings, custom_patterns=custom_patterns)
            return
        if "application/x-www-form-urlencoded" in mime_type:
            # The text copy is checked independently of params — a sanitizer
            # that redacts one copy but not the other must still be caught.
            # Manual splitting (not parse_qsl) preserves base64 '=' padding
            # in values.
            text_pairs = []
            for segment in text.split("&"):
                if "=" in segment:
                    name, _, val = segment.partition("=")
                    text_pairs.append((urllib.parse.unquote_plus(name), urllib.parse.unquote_plus(val)))
            _check_form_params(text_pairs, location + " (body)", findings, field_tiers, custom_patterns)
            return
        if mime_kind(mime_type) == "markup":
            _check_xml_fields(text, location + " (body)", findings, custom_patterns)


def _check_xml_fields(
    text: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
) -> None:
    """Check XML body for sensitive element names.

    Parses XML with stdlib ElementTree. Malformed XML is caught and skipped.

    Args:
        text: Raw XML text
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
    """
    field_tiers = _compile_field_tiers(custom_patterns)

    root = parse_xml(text)
    if root is None:
        return

    for elem in root.iter():
        tag = elem.tag
        # Strip namespace prefix if present: {http://ns}tagname -> tagname
        if "}" in tag:
            tag = tag.split("}", 1)[1]

        value = (elem.text or "").strip()
        if value and not is_redacted(value, custom_patterns):
            classified = _classify_field_finding(tag, value, field_tiers)
            if classified is not None:
                severity, pattern = classified
                findings.append(
                    Finding(
                        severity=severity,
                        location=location,
                        field=tag,
                        value=truncate(value),
                        reason=f"Sensitive XML element matching '{pattern.pattern}'",
                    )
                )

        # Check attributes (e.g., <password value="secret"/>)
        for attr_name, attr_value in elem.attrib.items():
            if not attr_value or is_redacted(attr_value, custom_patterns):
                continue
            classified = _classify_field_finding(attr_name, attr_value, field_tiers)
            if classified is not None:
                severity, pattern = classified
                findings.append(
                    Finding(
                        severity=severity,
                        location=location,
                        field=attr_name,
                        value=truncate(attr_value),
                        reason=f"Sensitive XML attribute matching '{pattern.pattern}'",
                    )
                )


# A JSON field whose key names a device identity and whose value has that
# identity's shape (classify_identity_field, the sanitizer's own predicate) is
# an error: the key states what the value is (ADR-13 determinism).
_IDENTITY_REASONS = {
    "serial_number": "Device serial number in a JSON field",
    "mac_address": "MAC address in a JSON field",
}


def _identity_finding(key: str, value: str, custom_patterns: str | dict[str, Any] | None) -> str | None:
    """Return the reason to report an identity field, or None when it is clean (``unredacted_identity``)."""
    identity = unredacted_identity(key, value, custom_patterns)
    return None if identity is None else _IDENTITY_REASONS[identity]


def check_json_fields(
    data: dict[str, Any] | list[Any],
    location: str,
    findings: list[Finding],
    path: str = "",
    custom_patterns: str | dict[str, Any] | None = None,
    _field_tiers: _FieldTiers | None = None,
    _depth: int = 0,
    _served: bool = False,
) -> None:
    """Recursively check JSON for sensitive fields.

    Args:
        data: JSON data (dict or list)
        location: Location string for findings
        findings: List to append findings to
        path: Current path in the JSON structure
        custom_patterns: Optional path to custom patterns file
        _field_tiers: Pre-compiled field patterns split by tier. Internal use only.
        _depth: Current recursion depth. Internal use only.
        _served: The JSON is a response body, where a credential-named value
            the sanitizer keeps or offers for review (``credential_value_action``)
            is not reported. Internal use only.
    """
    if _depth > JSON_MAX_DEPTH:
        return

    if _field_tiers is None:
        _field_tiers = _compile_field_tiers(custom_patterns)

    if isinstance(data, dict):
        for key, value in json_members(data):
            current_path = f"{path}.{key}" if path else key

            identity_reason = (
                _identity_finding(key, value, custom_patterns) if isinstance(value, str) else None
            )
            if identity_reason is not None:
                findings.append(
                    Finding(
                        severity="error",
                        location=location,
                        field=current_path,
                        value=truncate(value),
                        reason=identity_reason,
                    )
                )
            # A sensitive name holding a value that is neither empty nor redacted
            # (the name is tested first: the allowlist check is the costly one)
            elif (
                isinstance(value, str)
                and value
                and (classified := _classify_field_finding(key, value, _field_tiers)) is not None
                and not is_redacted(value, custom_patterns)
                and not (_served and classified[0] == "error" and credential_value_action(value) != "redact")
            ):
                severity, pattern = classified
                findings.append(
                    Finding(
                        severity=severity,
                        location=location,
                        field=current_path,
                        value=truncate(value),
                        reason=f"Sensitive JSON field matching '{pattern.pattern}'",
                    )
                )

            # Recurse
            if isinstance(value, dict | list):
                check_json_fields(
                    value,
                    location,
                    findings,
                    current_path,
                    custom_patterns,
                    _field_tiers=_field_tiers,
                    _depth=_depth + 1,
                    _served=_served,
                )

    elif isinstance(data, list):
        for i, item in enumerate(data):
            if isinstance(item, dict | list):
                check_json_fields(
                    item,
                    location,
                    findings,
                    f"{path}[{i}]",
                    custom_patterns,
                    _field_tiers=_field_tiers,
                    _depth=_depth + 1,
                    _served=_served,
                )


def check_content(
    content: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None = None,
    *,
    has_sanitized_url_credential: bool = False,
    serial_detectors: list[Any] | None = None,
    field_tiers: _FieldTiers | None = None,
    mime_type: str = "",
    keep_static_addresses: bool = False,
    mac_group_patterns: list[re.Pattern[str]] | None = None,
) -> None:
    """Check response content for PII patterns.

    Args:
        content: Response content string
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional path to custom patterns file
        has_sanitized_url_credential: When True, skip the bare base64 credential
            check for this entry's response body. Set by ``validate_har`` for
            entries listed in ``log._har_capture._sanitized_credentials`` —
            those entries' response bodies were already evaluated by the
            sanitizer's server-token preservation heuristic, so re-flagging
            them here would be a false positive.
        serial_detectors: High-confidence serial_number detectors (from
            ``high_confidence_serial_detectors``), applied delimiter-aware to
            candidate tokens. ``None`` compiles them from ``custom_patterns``;
            ``validate_har`` pre-compiles once per file.
        field_tiers: Pre-compiled field tiers (compiled on demand if omitted)
        mime_type: The body's declared Content-Type (read only with ``keep_static_addresses``)
        keep_static_addresses: Do not report MAC or IP addresses in a static
            script, stylesheet or plain-text body — the sanitizer's own
            ``keep_static_addresses`` decision (``keeps_static_addresses``)
        mac_group_patterns: Pre-compiled ``_compile_mac_group_patterns`` (compiled on demand if omitted)
    """
    # `content` is a whole response body, so the whole-string form is required.
    # `is_redacted` matches its allowlist families with `re.search` — right for
    # a single field value, wrong for a document. A run of six or more zeros
    # (`0{6,}` — a separator-less zero MAC, a zeroed counter, a `#000000` in
    # minified CSS) or a literal `XXX` / `REDACTED` anywhere in the body was
    # enough to skip every content check for that entry. 209 of 750 committed
    # fleet entries were being skipped this way, including an XB10 page
    # carrying a plaintext default Wi-Fi password.
    if not content or is_fully_redacted(content, custom_patterns):
        return

    stripped = content.strip()
    # A base64-wrapped JSON or URL payload is data, checked as the text it
    # wraps — the sanitizer sanitizes inside it rather than replacing it.
    payload = decode_base64_payload(stripped)
    if payload is not None:
        content = payload
    elif (
        not has_sanitized_url_credential
        and is_base64_credential(stripped)
        and not is_redacted(stripped, custom_patterns)
    ):
        findings.append(
            Finding(
                severity="error",
                location=location,
                field="content",
                value=truncate(stripped),
                reason="Bare base64 credential in response body",
            )
        )
        return

    # A body the sanitizer routes as JSON (route_body: it parses as a JSON
    # object or array, whatever its type) gets its field rules checked here:
    # identity keys and credential-named keys, the ones it redacts. Identity-
    # style names (username, login) are only flagged by the sanitizer and
    # are mostly translation-bundle keys in responses, so they are not
    # reported — a warning no sanitize run clears.
    field_macs: set[str] = set()
    data = parse_json_container(content)
    if data is not None:
        tiers = field_tiers if field_tiers is not None else _compile_field_tiers(custom_patterns)
        start = len(findings)
        check_json_fields(
            data, location, findings, "", custom_patterns, _field_tiers=replace(tiers, flag=()), _served=True
        )
        field_macs = {f.value for f in findings[start:] if f.reason == _IDENTITY_REASONS["mac_address"]}

    if serial_detectors is None:
        serial_detectors = _compile_serial_detectors(custom_patterns)
    # A JSON body is read one decoded string at a time — every value and key,
    # at any depth — as the sanitizer reads it: escapes (`\u003c`) hide no
    # markup, and no match runs from one string into the next.
    texts = iter_json_strings(data) if data is not None else (content,)
    seen_serials: set[str] = set()
    if mac_group_patterns is None:
        mac_group_patterns = _compile_mac_group_patterns(custom_patterns)
    tel_patterns = _compile_tel_patterns(custom_patterns)
    skip_addresses = keep_static_addresses and keeps_static_addresses(
        mime_type, route_body(mime_type, content)[0]
    )
    for text in texts:
        _scan_text(
            text,
            location,
            findings,
            custom_patterns,
            serial_detectors,
            field_macs,
            seen_serials,
            skip_addresses=skip_addresses,
            mac_group_patterns=mac_group_patterns,
            tel_patterns=tel_patterns,
        )


def _scan_text(
    text: str,
    location: str,
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None,
    serial_detectors: list[Any],
    field_macs: set[str],
    seen_serials: set[str],
    *,
    skip_addresses: bool = False,
    mac_group_patterns: Sequence[re.Pattern[str]] = (),
    tel_patterns: Sequence[re.Pattern[str]] = (),
) -> None:
    """Run the content text checks on one text: a whole body, or one decoded JSON string.

    Args:
        text: The text to scan
        location: Location string for findings
        findings: List to append findings to
        custom_patterns: Optional custom patterns
        serial_detectors: Compiled high-confidence vendor serial detectors
        field_macs: MACs already reported as identity fields of this body
        seen_serials: Vendor serials already reported for this body
        skip_addresses: Skip the MAC, IPv4 and IPv6 checks (a static asset
            under ``keep_static_addresses``)
        mac_group_patterns: The pattern file's MAC-in-its-own-layout patterns
        tel_patterns: ``_compile_tel_patterns``: the pattern file's ``tel_number``
    """
    # Each check first tests a character or word its pattern cannot match
    # without — most decoded JSON strings need none of the regexes.
    has_colon = ":" in text
    has_tag = "<" in text

    # Check for MAC addresses
    for match in MAC_PATTERN.finditer(text) if not skip_addresses and (has_colon or "-" in text) else ():
        mac = match.group(0)
        if mac in field_macs:
            continue
        # Documentation examples, and one byte repeated (broadcast, zero): the
        # sanitizer leaves the constants too, since scripts compare against them.
        if is_constant_mac(mac) or mac.upper() in ("AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55"):
            continue
        # Skip if it matches hash pattern
        if is_redacted(mac, custom_patterns):
            continue

        findings.append(
            Finding(
                severity="warning",
                location=location,
                field="content",
                value=mac,
                reason="Potential real MAC address",
            )
        )

    # MACs the pattern file spells in a layout of its own (`$001122334455`).
    for mac_regex in mac_group_patterns if not skip_addresses and "$" in text else ():
        for match in mac_regex.finditer(text):
            if match.group(MAC_GROUP) is None or is_redacted(match.group(0), custom_patterns):
                continue
            findings.append(
                Finding(
                    severity="warning",
                    location=location,
                    field="content",
                    value=match.group(0),
                    reason="Potential real MAC address",
                )
            )

    # The phone number of a `tel:` URI, which the sanitizer's pass 0 replaces.
    for tel_regex in tel_patterns if "tel:" in text.lower() else ():
        for match in tel_regex.finditer(text):
            findings.append(
                Finding(
                    severity="warning",
                    location=location,
                    field="content",
                    value=match.group(0),
                    reason="Phone number in a tel: URI",
                )
            )

    # Check for serial numbers
    for pattern in SERIAL_PATTERNS if SERIAL_LABEL_HINT_RE.search(text) else ():
        for match in pattern.finditer(text):
            value = match.group(match.lastindex or 0)
            if not is_redacted(value, custom_patterns):
                findings.append(
                    Finding(
                        severity="warning",
                        location=location,
                        field="content",
                        value=truncate(value),
                        reason="Potential serial number",
                    )
                )

    # Labeled default credentials in sibling-element label/value pairs
    # (Technicolor "Device Label Information" sticker block). The SAME compiled
    # patterns the sanitizer's pass 7c uses are imported here, so the two
    # cannot drift apart on what counts as a labeled default credential — the
    # 0.12.1 serial reconciliation fixed that for vendor serial tokens only,
    # leaving this layer divergent (validate had no label-anchored credential
    # check at all).
    #
    # Severity for the password is error, matching ADR-13's rule for
    # deterministic matches: the label states outright that the value is a
    # password, so an unredacted match is a known credential leak, not a maybe.
    # This is the gate that blessed a contributor's real Wi-Fi password on its
    # way to a public issue tracker. The SSID is a warning — it identifies
    # the network rather than authenticating to it.
    for sibling_pattern, sibling_severity, sibling_reason in (
        (
            (SIBLING_PASSWORD_RE, "error", "Plaintext password in a labeled field"),
            (SIBLING_SSID_RE, "warning", "Wi-Fi network name (SSID) in a labeled field"),
            (SSID_ATTRIBUTE_RE, "warning", "Wi-Fi network name (SSID) in an SSID-named element"),
        )
        if has_tag
        else ()
    ):
        for match in sibling_pattern.finditer(text):
            value = match.group(2)
            if is_structural_value_sensitive(value, custom_patterns):
                findings.append(
                    Finding(
                        severity=sibling_severity,
                        location=location,
                        field="content",
                        value=truncate(value),
                        reason=sibling_reason,
                    )
                )

    for option_value, _offset in iter_ssid_option_values(text, custom_patterns) if has_tag else ():
        findings.append(
            Finding(
                severity="warning",
                location=location,
                field="content",
                value=truncate(option_value),
                reason="Wi-Fi network name (SSID) in an SSID-named dropdown",
            )
        )

    # A pipe-delimited value the page's own script writes into a password- or
    # SSID-named sink (`$('#wirelessPassword1').html(tagValues[6])`), or into
    # an SSID or Device Name column of a table it draws. The
    # sanitizer's redact_pipe_sink_values replaces what this iterator yields,
    # in every body, so a finding here is one a sanitize run clears. Severity
    # follows the labeled pairs above: the script names the password (or the
    # recovery answer that resets it) outright.
    for sink_kind, sink_value, _offset in iter_pipe_sink_values(text, custom_patterns):
        findings.append(
            Finding(
                severity="error" if sink_kind in ("password", "answer") else "warning",
                location=location,
                field="content",
                value=truncate(sink_value),
                reason=_PIPE_SINK_REASONS[sink_kind],
            )
        )

    # Vendor-format serials as standalone tokens — delimiter-aware. Mirrors
    # the sanitizer's redact_vendor_serials pass: the same high-confidence
    # serial_number detectors applied to the same token extraction, so what
    # the sanitizer auto-redacts, validate errors on when found unredacted.
    # (A Netgear serial inside RouterStatus.htm's tagValueList has no label
    # for SERIAL_PATTERNS to anchor on; without this, validate blessed that
    # leak.) Severity is error: a vendor-format match is a known serial
    # layout, not a maybe.
    if serial_detectors:
        for token_match in VENDOR_SERIAL_TOKEN_RE.finditer(text):
            token = token_match.group(0)
            if token in seen_serials:
                continue
            reason = match_vendor_serial(token, serial_detectors)
            if reason is not None and not is_redacted(token, custom_patterns):
                seen_serials.add(token)
                findings.append(
                    Finding(
                        severity="error",
                        location=location,
                        field="content",
                        value=truncate(token),
                        reason=f"Vendor-format serial number ({reason})",
                    )
                )

    # Check for public IPs. Netmasks, reserved first octets (255.x broadcast
    # masks, 0.x), and version-string shapes (per is_valid_ip_address) match
    # the dotted-quad pattern but are not host addresses — the sanitizer
    # preserves all of them, so flagging them here puts cosmetic noise on
    # every healthy capture.
    ipv6_spans = [] if skip_addresses else ipv6_host_spans(text)
    for match in IP_PATTERN.finditer(text) if not skip_addresses and "." in text else ():
        ip = match.group(1)
        if any(start <= match.start() < end for start, end in ipv6_spans):
            continue  # the IPv4 tail of an IPv4-mapped IPv6 address, reported as IPv6
        if is_dash_glued_version(text, match.start(1)):
            continue  # a version string's tail (S1TC-203.4.5.6), which the sanitizer keeps
        if (
            not is_private_ip(ip)
            and not ip.startswith(("255.", "0."))
            and not is_netmask(ip)
            and is_valid_ip_address(ip)
            and not is_redacted(ip, custom_patterns)
        ):
            findings.append(
                Finding(
                    severity="warning",
                    location=location,
                    field="content",
                    value=ip,
                    reason="Potential public IP address",
                )
            )

    # IPv6 addresses: every one the sanitizer's IPv6 pass rewrites (the same
    # IPV6_RE candidates is_ipv6_host_address accepts), in every body route — a
    # link-local EUI-64 address embeds the device's MAC. Its placeholders
    # (the 2001:db8:: documentation prefix, the static "::") are allowlisted.
    for start, end in ipv6_spans:
        address = text[start:end]
        if not is_redacted(address, custom_patterns):
            findings.append(
                Finding(
                    severity="warning",
                    location=location,
                    field="content",
                    value=address,
                    reason="Potential IPv6 address",
                )
            )


def validate_har(
    har_path: Path | str,
    custom_patterns: str | dict[str, Any] | None = None,
    *,
    keep_static_addresses: bool = False,
) -> list[Finding]:
    """Validate a HAR file for secrets/PII.

    Args:
        har_path: Path to HAR file (.har or .har.gz)
        custom_patterns: Optional path to custom patterns JSON file
        keep_static_addresses: Match a sanitize run made with the same option:
            MAC and IP addresses in script, CSS and plain-text bodies are not
            reported

    Returns:
        List of findings (empty if clean)

    Example:
        >>> findings = validate_har("device.har")
        >>> if findings:
        ...     print(f"Found {len(findings)} issues")
    """
    har_path = Path(har_path)
    findings: list[Finding] = []

    # Compiled once per file and applied per entry.
    serial_detectors = _compile_serial_detectors(custom_patterns)
    field_tiers = _compile_field_tiers(custom_patterns)
    mac_group_patterns = _compile_mac_group_patterns(custom_patterns)

    har_data = load_har(har_path)
    check_har_types(har_data)

    # A length-preserving run's stand-ins look like values; the file's record
    # says which they are (ADR-25).
    with stand_ins_scope(recorded_stand_ins(har_data)):
        return _validate_loaded(
            har_data,
            findings,
            custom_patterns,
            keep_static_addresses=keep_static_addresses,
            serial_detectors=serial_detectors,
            field_tiers=field_tiers,
            mac_group_patterns=mac_group_patterns,
        )


def _validate_loaded(
    har_data: dict[str, Any],
    findings: list[Finding],
    custom_patterns: str | dict[str, Any] | None,
    *,
    keep_static_addresses: bool,
    serial_detectors: list[Any],
    field_tiers: _FieldTiers,
    mac_group_patterns: list[re.Pattern[str]],
) -> list[Finding]:
    """``validate_har`` on a loaded, type-checked HAR, inside its stand-in scope."""
    log = har_data.get("log", {})
    entries = log.get("entries", [])

    stale_version = stale_sanitizer_version(log)
    if stale_version is not None:
        findings.append(
            Finding(
                severity="warning",
                location="Sanitization metadata",
                field="version",
                value=stale_version,
                reason=(
                    f"Sanitized by har-capture {stale_version}, before {MIN_SANITIZER_VERSION} corrected "
                    "sanitizer output; re-sanitize from the raw capture"
                ),
            )
        )

    unreviewed = unreviewed_flagged(log)
    if unreviewed is not None:
        outcome, flagged = unreviewed
        findings.append(
            Finding(
                severity="error",
                location="Sanitization metadata",
                field="review",
                value=outcome,
                reason=(
                    f"{flagged} flagged value(s) were never decided (review: {outcome}) and remain in the file "
                    "as captured; run `har-capture sanitize` on it from a terminal and review them, "
                    "or decide them in its review report and pass --apply-review"
                ),
            )
        )

    # Entries whose URL credentials were sanitized by har-capture — the sanitizer
    # already applied the server-token preservation heuristic to their response
    # bodies, so re-running the bare base64 check here would be a false positive.
    url_cred_entry_indices = annotated_url_credential_entries(log)

    for i, entry in enumerate(entries):
        request = entry.get("request", {})
        response = entry.get("response", {})

        url = request.get("url", "")
        location = f"Entry {i}: {truncate(url, 60)}"

        # The query as the URL string and as the parsed array: one query recorded
        # twice, so a finding in both is reported once.
        seen: set[tuple[str, str]] = set()
        check_url(url, f"{location} (url)", findings, custom_patterns, field_tiers=field_tiers, seen=seen)
        check_query_string(
            request.get("queryString"),
            f"{location} (queryString)",
            findings,
            custom_patterns,
            field_tiers=field_tiers,
            seen=seen,
        )

        # Check request headers
        check_headers(request.get("headers", []), f"{location} (request)", findings, custom_patterns)

        # Check response headers
        check_headers(response.get("headers", []), f"{location} (response)", findings, custom_patterns)

        # Referer / Location / Content-Location, and HAR's redirectURL copy of
        # Location, carry a URL whose query can repeat the request URL's
        # credential or sensitive parameters.
        redirect_url = response.get("redirectURL")
        if isinstance(redirect_url, str):
            check_url(
                redirect_url, f"{location} (redirectURL)", findings, custom_patterns, field_tiers=field_tiers
            )
        for side, headers in (("request", request.get("headers")), ("response", response.get("headers"))):
            for header in headers if isinstance(headers, list) else []:
                if (
                    isinstance(header, dict)
                    and str(header.get("name", "")).lower() in URL_VALUED_HEADERS
                    and isinstance(header.get("value"), str)
                ):
                    check_url(
                        header["value"],
                        f"{location} ({side} header {header['name']})",
                        findings,
                        custom_patterns,
                        field_tiers=field_tiers,
                    )

        # Check POST data
        check_post_data(request.get("postData"), f"{location} (request)", findings, custom_patterns)

        check_security_details(
            entry.get("_securityDetails"), f"{location} (certificate)", findings, custom_patterns
        )

        # Check response content
        content_data = response.get("content", {})

        # Handle $fixture references (skip - content is in separate file)
        if "$fixture" in content_data:
            continue

        # The sanitizer's own decoder: a transport-encoded body is checked as
        # the text it carries, and binary is left alone by both tools.
        text = decode_transport_body(content_data)
        if text is None:
            continue

        check_content(
            text,
            f"{location} (content)",
            findings,
            custom_patterns,
            has_sanitized_url_credential=(i in url_cred_entry_indices),
            serial_detectors=serial_detectors,
            field_tiers=field_tiers,
            mime_type=str(content_data.get("mimeType") or ""),
            keep_static_addresses=keep_static_addresses,
            mac_group_patterns=mac_group_patterns,
        )

    return findings


# Legacy exports for backwards compatibility
SENSITIVE_HEADERS: list[str] = [
    name
    for key in ("full_redact", "cookie_redact", "scheme_redact")
    for name in load_sensitive_patterns().get("headers", {}).get(key, [])
]
SENSITIVE_FIELDS: list[str] = _load_sensitive_fields()
