# Validation Spec

## Purpose

This spec describes the post-sanitization validation pipeline that checks HAR files for PII that survived sanitization.
It covers what `secrets.py` checks, the difference between the `validate` CLI command and the pre-commit hook usage, how
`_field_tiers` and `_depth` parameters work in `check_json_fields`, and the relationship between validation patterns and
sanitization patterns.

It also covers **capture-completeness validation** (`completeness.py`), a second, independent axis: `secrets.py` asks
"did something leak *into* this file?" while `completeness.py` asks "is the evidence that should be here *missing*?"
Both run over any HAR regardless of origin.

## Key Files

| File                                           | Role                                                                           |
| ---------------------------------------------- | ------------------------------------------------------------------------------ |
| `src/har_capture/validation/secrets.py`        | PII leak detection: `validate_har()`, `check_json_fields()`, finding dataclass |
| `src/har_capture/validation/completeness.py`   | Capture-completeness: mid-session detection, POST coverage, `load_har()`       |
| `src/har_capture/validation/artifacts.py`      | `.har`/`.har.gz` pair consistency: `stale_compressed_sibling()`                |
| `src/har_capture/validation/provenance.py`     | Sanitizer-version floor: `MIN_SANITIZER_VERSION`, `stale_sanitizer_version()`  |
| `src/har_capture/cli/_completeness_display.py` | Shared renderer used by `get`, `sanitize`, and `validate`                      |
| `src/har_capture/patterns/redaction.py`        | `is_redacted()` — checks if a value has already been sanitized                 |
| `src/har_capture/patterns/sensitive.json`      | Sensitive header and field patterns used by validation                         |
| `src/har_capture/patterns/allowlist.json`      | Redaction recognition patterns                                                 |
| `src/har_capture/cli/validate.py`              | `har-capture validate` CLI command                                             |

## Validation vs Sanitization

The validation module and sanitization module use overlapping pattern sources but serve fundamentally different
purposes:

| Aspect              | Validation (`secrets.py`)                                                                             | Sanitization (`har.py`)                     |
| ------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| **Purpose**         | Detect PII that wasn't redacted                                                                       | Remove PII from HAR files                   |
| **Action**          | Report findings; block commit                                                                         | Replace values with hashes/placeholders     |
| **Trigger**         | Pre-commit hook or `validate` CLI                                                                     | `sanitize` CLI or `get` capture             |
| **Scope**           | Field names + header names + formats + content                                                        | Field values + response content             |
| **Pattern sources** | sensitive.json + domain serial detectors + hard-coded regexes                                         | pii.json + sensitive.json + domain          |
| **Heuristics**      | None — pattern-based only (shared vendor-serial detectors are deterministic patterns, not heuristics) | Full engine (entropy, detectors, adjacency) |
| **Correlation**     | N/A                                                                                                   | Preserves via salted hashing                |
| **Output**          | `list[Finding]`                                                                                       | Sanitized HAR + `SanitizationReport`        |

**Interaction between the two:**

1. Sanitization (Pass 1) processes the HAR, replacing PII with hashes
1. Validation checks the sanitized output to verify nothing was missed
1. Validation calls `is_redacted()` to suppress findings for values that are already properly sanitized
1. Both modules load patterns from `sensitive.json` and share code-level detectors from `patterns/redaction.py` (MAC,
   URL credentials); validation also uses hard-coded regexes for label-anchored serial and IP detection in content

## Finding Dataclass

```python
@dataclass
class Finding:
    severity: str    # "error" or "warning"
    location: str    # Where in the HAR (e.g., "Entry 0: https://192.168.1.1/")
    field: str       # Field name/path (e.g., "Authorization", "postData.password")
    value: str       # Truncated suspicious value (max 40 chars)
    reason: str      # Human explanation (e.g., "Sensitive header not redacted")
```

Severity levels:

- **error**: High-confidence PII leak — should block commit (sensitive headers, base64 credentials, **auto-redact-tier**
  field names like password/token/secret, vendor-format serial numbers)
- **warning**: Lower confidence — informational (MAC addresses in content, label-anchored serial candidates, public IPs,
  **flag-tier** field names like username/login/domain)

**Field-name severity model.** Field-name findings follow the same two tiers the sanitizer uses
(`sensitive.json fields`): a name matching `auto_redact_patterns` asserts a credential — an unredacted value is an
**error**; a name matching `flag_patterns` asserts identity-adjacent content the sanitizer itself only flags for review
— an unredacted value is a **warning**. A flag-tier field whose value is a factory-default username
(`KNOWN_DEFAULT_USERNAMES`: `admin`, `user`) is **suppressed entirely**: the value is fixed per device family and
carries no identifying content, and a gate that is red on every healthy capture trains contributors to ignore it.
Suppression never applies to auto-redact-tier names — `admin` in a password field is a real credential leak. The model
applies uniformly to form params, urlencoded bodies, JSON fields, XML elements/attributes, and URL query parameters via
`_classify_field_finding`.

A flag-tier warning is the one finding a sanitize run leaves in place on purpose: the sanitizer offers the value for
review and keeps it unless the user redacts it, so the warning is the reviewer's prompt, not a leak ADR-14 requires a
remedy for. In a request — form params, POST bodies, query parameters — a flag-tier name holds what someone typed (a
username), so the warning stays. In a response body's JSON it is not reported: there such names are mostly translation
keys, and a warning on firmware text would prompt nothing (see "JSON fields" under `check_content` below). Across the
fleet after sanitize the flag-tier warnings are 174, all on `login`- and `username`-named request fields.

## Entry Point

```python
def validate_har(
    har_path: str | Path,
    custom_patterns: str | None = None,
) -> list[Finding]:
    """Validate a HAR file for PII leaks. Returns empty list if clean."""
```

1. Load HAR (JSON or gzip-compressed)
1. `check_har_types()` — the sanitizer's type boundary
   ([Sanitization Spec — Type Boundary](SANITIZATION_SPEC.md#type-boundary)); a field of the wrong type raises
   `HarValidationError` naming it
1. Every check below runs inside `stand_ins_scope(recorded_stand_ins(har))`: the stand-ins a length-preserving run
   recorded count as redacted ([Redaction Integration](#redaction-integration))
1. For each entry in `log.entries`:
   - `check_url(entry.request.url)` and `check_query_string(entry.request.queryString)` → URL credentials and sensitive
     query parameters, reported once across the two
   - `check_headers(entry.request.headers)` → Sensitive header detection
   - `check_headers(entry.response.headers)` → Same for response
   - `check_url(header.value)` for each `Referer` / `Location` / `Content-Location`, and
     `check_url(response.redirectURL)` → the same query checks
   - `check_post_data(entry.request.postData)` → Form field + JSON body scanning
   - `check_security_details(entry._securityDetails)` → a MAC in a TLS certificate name
   - `check_content(entry.response.content)` → bare base64 credentials, JSON fields, MAC, serial, IPv4, IPv6 in text
     content. The body is read with the sanitizer's decoder, `decode_transport_body()`: a transport-encoded body is
     checked as the text it carries, and a binary body is not checked — the sanitizer leaves it untouched too
     ([ADR-16](../ARCHITECTURE_DECISIONS.md#adr-16-transport-encoding-is-not-content))
1. Return accumulated `list[Finding]`

## Check Functions

### `check_url(url, location, findings, custom_patterns, *, field_tiers, seen)` and `check_query_string(params, ...)`

Check a query wherever it appears — the request URL, the parsed `queryString` array, the URL in a `Referer`, `Location`
or `Content-Location` header (`URL_VALUED_HEADERS`), and the response's `redirectURL` — with the rules the sanitizer
applies to it, so an error reported here is one a sanitize run removes (see
[Sanitization Spec — URL Sanitization](SANITIZATION_SPEC.md#url-sanitization)):

```text
https://device.local/status.html?login_YWRtaW46cGFzcw==
                                 ^^^^^^^^^^^^^^^^^^^^^^
                                 marker + base64("admin:pass")
```

1. A password in the URL's userinfo (`split_url_password()`: the `user:password` part ahead of the host) → **error**,
   unless `is_redacted()` recognizes it as a placeholder.
1. Read the query with `url_query()` — from the first `?` to the next `#`, as the sanitizer does, rather than
   `urlparse`, which raises on a URL it cannot parse — and split it on `&` (not `parse_qsl`, which would strip base64
   padding); a `queryString` entry is rejoined into its segment with `query_param_segment()`.
1. A credential in any shape `find_query_credential()` recognizes (bare, marker-prefixed, keyed — under any name) →
   **error**, unless `is_redacted()` recognizes it as a placeholder.
1. Otherwise an auto-redact-tier name with an unredacted value → **error**, judged by the
   [field tiers](#finding-dataclass) exactly as for form fields.
1. Otherwise a base64-wrapped JSON or URL payload (`find_query_payload()`) is checked inside — a JSON payload with
   `check_json_fields()`, a URL payload with `check_url()` — under any other name, including an identity-style one: the
   sanitizer sanitizes inside it rather than flagging it. Only errors found inside are reported: nothing inside a
   payload is offered for review, so a warning there would have no remedy.
1. Otherwise a flag-tier name → **warning**, a factory-default username suppressed. Empty values are skipped.

This is the sanitizer's own decision order (`_classify_query_param`), so what one tool does to a parameter, the other
checks for.

The URL string and the `queryString` array are one query recorded twice, so `validate_har` passes both the same `seen`
set and a finding present in both is reported once. A URL-valued header is a different place the value leaked to and is
reported on its own.

### `check_security_details(details, location, findings, custom_patterns)`

Reads `_securityDetails.subjectName` and `issuer` as a device identity field
([ADR-17](../ARCHITECTURE_DECISIONS.md#adr-17-a-device-cas-certificate-name-is-a-device-identity)): each MAC
`certificate_name_macs()` finds there — the whole name in any MAC layout, bare 12-hex included, or a colon or hyphen MAC
inside it — is an **error** (`MAC address in a TLS certificate name`, field `_securityDetails.<name>`) unless it is a
MAC placeholder (`is_mac_placeholder()`, recognized here because the value is known to be a MAC) or allowlisted. A
constant MAC is not reported, and neither is a self-signed name: the sanitizer only offers it for review.

### `check_headers(headers, location, findings)`

Checks a header whose name (case-insensitive) is **exactly** one of the sanitizer's three sets from `sensitive.json`
(`headers.full_redact`, `headers.cookie_redact`, `headers.scheme_redact`) — the sanitizer matches names exactly, so a
header that merely contains one (`X-Cookie-Consent`) is not one it rewrites and is not reported. Each secret part of the
value is checked on its own with `is_fully_redacted()`, so a placeholder in one part does not clear the header:

1. **Cookie headers**: the segments `cookie_segment_actions()` marks as cookie data — the classification the sanitizer
   rewrites (see [Sanitization Spec — Header Sanitization](SANITIZATION_SPEC.md#header-sanitization)): every request
   `Cookie` pair's value and nameless segment, and for a Set-Cookie that is not attributes-only
   (`is_cookie_attributes_only()`), the first segment and any unreserved pair after it. `a=COOKIE_…; sid=realsecret99`,
   `path=s3cr3t` and `Secure=abc123; Path=/` are reported; `Secure; HttpOnly` is not.
1. **Scheme headers** (`Authorization`, `Proxy-Authorization`): the credential after a recognized scheme
   (`KNOWN_AUTH_SCHEMES`), else the whole value — `Bearer AUTH_… realsecret99` is reported.
1. **Full-redact headers**: the whole value.
1. Empty header values are skipped.

Severity: **error**

### `check_post_data(post_data, location, findings)`

Checks form field names and JSON body content:

**Form params** (`postData.params`):

1. For each parameter, classify `name` via `_classify_field_finding` (see the
   [field-name severity model](#finding-dataclass)): `auto_redact_patterns` match → **error**, `flag_patterns` match →
   **warning**, flag-tier match with a factory-default username value → suppressed
1. Unless the name is auto-redact-tier, a value that is a base64 JSON or URL payload is checked inside instead, errors
   only — the sanitizer's order, as in `check_url` above
1. If matched, check if `value` is already redacted
1. Report if value is not redacted
1. If the name did NOT match but the form is **login-shaped** (any parameter name in the form matches a sensitive
   pattern) and the value is base64 that decodes to printable text (`is_base64_decodable_text()`), report a **warning**
   — the backstop for vendor credential field names the patterns don't know yet (Sercomm/Hitron `pws`)

**Form-urlencoded body** (`postData.text` with `application/x-www-form-urlencoded` content type):

1. Split into name/value pairs manually (not `parse_qsl` — it strips base64 `=` padding), percent-decode both
1. Run the same checks as form params, with the location suffix `(body)`
1. The text copy is checked independently of `params` — a sanitizer that redacts one copy but not the other must still
   be caught
1. Values are judged by field name, as the sanitizer judges them: a MAC, IP address or email under a field name that is
   not sensitive is not reported (see [SANITIZATION_SPEC — POST data](SANITIZATION_SPEC.md#post-data-sanitization))

**Body text** (`postData.text`), in the sanitizer's order: skipped only when the whole text is one placeholder
(`is_fully_redacted()` — `is_redacted()` searches, so a `#000000` anywhere would skip a body). Then:

1. Text that parses as a JSON object or array (`parse_json_container()`) is JSON whatever its content type — a
   `text/plain` XHR body, or JSON under jQuery's form-urlencoded default — and gets `check_json_fields()`
1. Otherwise a form-urlencoded body is split into pairs and checked as form params

**XML body** (`postData.text` of a markup type, `mime_kind()`: `text/xml`, `application/xml`, any `+xml` such as
`application/soap+xml` — the sanitizer's predicate too):

1. Parse XML with `parse_xml()`, the sanitizer's parse too (`xml.etree.ElementTree`; a lone surrogate is read as U+FFFD,
   so it does not switch off the check)
1. Walk element tree, checking element tag names and attribute names against sensitive field patterns
1. Strip namespace prefixes if present (`{http://ns}tagname` → `tagname`)
1. Report findings for elements whose text content is not redacted
1. Report findings for attributes whose values are not redacted (e.g., `<field password="..."/>` where the attribute
   carries a real credential)
1. Malformed XML is caught and skipped (no findings, no crash)

Severity: **tiered** — error for auto-redact-tier names, warning for flag-tier names, factory-default usernames in
flag-tier fields suppressed. The same model applies to every branch above (form params, urlencoded body, JSON, XML).

### `check_content(content, location, findings, custom_patterns, **keywords)`

Detects PII patterns in response content text. Keyword-only: `has_sanitized_url_credential`, `serial_detectors`,
`field_tiers` (pre-compiled, as for `check_json_fields`), `mime_type` and `keep_static_addresses` (the sanitizer's
[static-asset option](SANITIZATION_SPEC.md#static-assets-and-example-addresses): with it, no MAC, IPv4 or IPv6 address
is reported in a script, CSS or plain-text body, by the same `keeps_static_addresses()` decision), and
`mac_group_patterns` (pre-compiled). A pattern whose regex names a `mac` group (the network-device `$001122334455` form)
is reported as a potential real MAC, unless the match is a placeholder the allowlist recognizes. The active pattern
file's `tel_number` match (the number of a `tel:` URI, which the sanitizer's pass 0 replaces) is reported as a phone
number in a `tel:` URI; a domain that leaves `tel_number` out of `include_patterns` leaves it out of `validate` too. The
IPv4 check skips a dotted quad glued by a dash to a version token (`is_dash_glued_version()`), as both sanitizer engines
do.

**Whole-body redaction guard.** The early return uses `is_fully_redacted()`, not `is_redacted()`. `is_redacted()` is a
single-*value* predicate that matches its allowlist families with `re.search`, so at body scale a run of six or more
zeros (`0{6,}` — a separator-less zero MAC, a zeroed counter, a `#000000` in minified CSS) or a literal `XXX` /
`REDACTED` anywhere in the body would make the entire page look already-redacted and skip every check below. 209 of 750
committed fleet entries contain such a run, including an XB10 page holding a plaintext default Wi-Fi password.
`is_fully_redacted()` requires the whole string to be one opaque placeholder token: no whitespace, no markup, no
structural punctuation, and a match accounting for the entire token rather than appearing inside it.

**Bare base64 credentials:**

- Strips whitespace from the content, then calls `is_base64_credential()` on the entire body
- Matches only when the whole body is a bare `base64(user:pass)` token (e.g. a router echoing its auth token)
- A body that is base64 of a JSON object or array, or of a URL (`decode_base64_payload()`), is a payload, not a
  credential: the checks below run on the text it wraps, as the sanitizer sanitizes inside it
- Returns early after flagging — suppresses MAC/serial/IP checks on the same body to avoid noise
- When `has_sanitized_url_credential=True`, skips this check. Set by `validate_har` for entries listed in
  `log._har_capture._sanitized_credentials` — those entries' response bodies were already evaluated by the sanitizer's
  server-token preservation heuristic, so re-flagging them here would be a false positive.

Severity: **error**

**JSON fields (error):**

- A body the sanitizer routes as JSON (`route_body()`: text that parses as a JSON object or array, whatever its type —
  HNAP answers JSON as `text/html`) has its fields checked by `check_json_fields()`, with the rules the sanitizer
  redacts by: identity fields and credential-named keys. Flag-tier names (`username`, `login`) are not reported here —
  in responses they are mostly translation-bundle keys, and the sanitizer only offers them for review, so a warning
  would have no sanitize remedy. Likewise a credential-named value the sanitizer keeps or offers for review
  (`credential_value_action()`: a button word, or prose) is not reported in a response; in a POST body every unredacted
  credential-named value is an error, except a protocol keyword (`is_protocol_keyword()`), which the sanitizer keeps
- Only string values are judged, as the sanitizer judges them: a boolean, number or container under a credential- or
  identity-named key is not reported (the fleet holds 54 booleans there and nothing else)
- A MAC reported as an identity field is not reported again by the MAC scan below
- An object that repeats a key is checked member by member, the shadowed earlier values included (`json_members()`): the
  parser keeps only the last, and the sanitizer drops the others by re-serializing

**Unit of text.** Every check below reads a text body whole, and a JSON body one decoded string at a time — each value
and each object key, at any depth (`iter_json_strings()`) — the unit the sanitizer's passes rewrite. An escape
(`\u003c`) hides no markup, and no pattern pairs a label in one string with a value in the next.

**MAC addresses:**

- Pattern: `MAC_RE`, the sanitizer's own definition (see
  [Sanitization Spec — MAC addresses](SANITIZATION_SPEC.md#mac-addresses))
- Skips a constant MAC — one byte repeated, broadcast or zero (`is_constant_mac()`, which the sanitizer also leaves
  alone) — and the documentation examples `AA:BB:CC:DD:EE:FF` and `00:11:22:33:44:55`
- Checks via `is_redacted()` before reporting

**Serial numbers (label-anchored, warning):**

- Imports the sanitizer's own pattern, `SERIAL_LABEL_RE` from `sanitization/html.py` (pass 2; see
  [`SANITIZATION_SPEC.md`](SANITIZATION_SPEC.md#sibling-element-and-structural-labelvalue-rules)), so every labeled
  serial reported here is one a sanitize run removes, in every body route (`redact_labeled_serials()`). A label that
  merely contains `serial` (`cmSerialNumber:`) is not a serial label, and a label whose value is a template placeholder
  (`<?get_cm_sn>`) does not reach across the table row to the next row's firmware name
- Checks via `is_redacted()` before reporting

**Labeled credentials and network names (structural, error / warning):**

- Imports the compiled patterns from `sanitization/html.py` (`SIBLING_PASSWORD_RE`, `SIBLING_SSID_RE`,
  `SSID_ATTRIBUTE_RE`, `iter_ssid_option_values`) rather than restating them, so the sanitizer's pass 7c, `validate`,
  and `check_for_pii` cannot drift apart on what counts as a labeled credential
- A **password** in a labeled field is an **error**: the label states outright that the value is a credential, so an
  unredacted match is a known leak, not a maybe (the ADR-13 determinism rule)
- A **Wi-Fi network name** is a **warning**: an SSID identifies a network rather than authenticating to it
- Values passing `is_redacted()` are skipped, so re-validating a sanitized capture stays quiet
- See the structural label/value rule in
  [`SANITIZATION_SPEC.md`](SANITIZATION_SPEC.md#sibling-element-and-structural-labelvalue-rules)

**Pipe-delimited values the page writes into a named sink (error / warning):**

- Reports what `iter_pipe_sink_values` (`sanitization/html.py`) yields: a position of a
  `script_variables.pipe_delimited` blob that the page's own script writes into a password-, answer- or SSID-named sink
  (`$('#wirelessPassword1').html(tagValues[6])`), or into a table column headed `SSID`, `Network Name` or `Device Name`,
  whose value is not empty, a placeholder, a safe word or an index
- A **password** or **password-recovery answer** is an **error**, and a **Wi-Fi network name** or **device name** a
  **warning**, as for the labeled pairs above
- The sanitizer replaces the same values from the same iterator in every body (pass 13b and the non-HTML text route), so
  a finding here is one a sanitize run clears; without a pattern file that names a blob, nothing is reported
- See [Pipe-Delimited Sinks](SANITIZATION_SPEC.md#pipe-delimited-sinks-pass-13b) and
  [ADR-24](../ARCHITECTURE_DECISIONS.md#adr-24-the-pages-own-script-names-a-pipe-delimited-credential)

**Vendor-format serials (delimiter-aware, error):**

- Applies the **high-confidence** `serial_number` detectors from the loaded patterns (`--patterns`; domain knowledge,
  e.g. the Netgear 13-char layout) to delimiter-bounded candidate tokens (`VENDOR_SERIAL_TOKEN_RE`) — the same detectors
  and token extraction the sanitizer's `redact_vendor_serials` pass auto-redacts with, so the two tools agree on what
  counts as a vendor serial
  ([ADR-13](../ARCHITECTURE_DECISIONS.md#adr-13-high-confidence-vendor-serial-formats-are-deterministic--auto-redact-and-validate-error-delimiter-aware))
- Exists because a serial inside a pipe-delimited blob (`tagValueList`) has no label for the patterns above to anchor on
- An unredacted fullmatch is an **error**: a vendor-format match is a known serial layout, not a maybe
- Each distinct token is reported once per content body; `validate_har` compiles the detectors once per file and passes
  them via `serial_detectors`

**Public IPs:**

- Non-private IPv4 addresses (excludes 10.x, 172.16-31.x, 192.168.x, localhost) — a dotted quad that is part of a longer
  dotted number (an SNMP OID) is not an address and is not reported
- Excludes redacted placeholders (10.255.x.x, 192.0.2.x)
- Excludes netmasks (`is_netmask()`: contiguous-bit masks like 255.255.252.0), reserved first octets (255.x, 0.x), and
  version-string shapes (via `is_valid_ip_address()`) — the sanitizer preserves all of these, so flagging them would put
  cosmetic noise on every healthy capture

**Line numbers:**

- Findings include line numbers in content for precise location

Severity: **warning**

**IPv6 addresses:**

- `IPV6_RE` candidates that `is_ipv6_host_address()` accepts — the sanitizer's own IPv6 pass (`patterns/redaction.py`),
  so a clock time, a MAC, the unspecified `::`, the loopback `::1` and a block name such as `2000::` are not reported,
  and every address that is gets rewritten by any sanitize run, in every body route
- Reported because a global address locates the subscriber and an EUI-64 link-local address embeds the device's MAC;
  JSON bodies across the cable_modem_monitor fleet hold 960 IPv6 addresses
- Placeholders (the `2001:db8::` documentation prefix) are skipped via `is_redacted()`
- An IPv4-mapped address (`::ffff:1.2.3.4`) is one address: its dotted-quad tail is not reported again by the public-IP
  scan (`ipv6_host_spans()`)

Severity: **warning**

### `check_json_fields(data, location, findings, path, custom_patterns, _field_tiers, _depth, _served)`

Recursively scans JSON structures for sensitive field names and identity fields.

**Identity fields (error).** A key naming a device identity whose value has that identity's shape
(`unredacted_identity()`, built on the sanitizer's own `classify_identity_field()`; see
[JSON Body Traversal](SANITIZATION_SPEC.md#json-body-traversal)) is reported as "Device serial number in a JSON field"
or "MAC address in a JSON field". The key states what the value is, so the finding is deterministic (ADR-13). Under a
MAC-named key a MAC placeholder in any layout (`is_mac_placeholder()` — bare and dotted placeholders are not in the
global allowlist, since a bare `02…` hex run in free text could be anything), a constant MAC, or an allowlisted value is
clean. An identity finding replaces the field-tier check for that member.

#### Full Signature

```python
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
```

#### Public Parameters

| Parameter         | Type                | Description                                                   |
| ----------------- | ------------------- | ------------------------------------------------------------- |
| `data`            | dict \| list        | JSON structure to scan                                        |
| `location`        | str                 | HAR location for findings (e.g., "Entry 5 (request body)")    |
| `findings`        | list\[Finding\]     | Accumulator list (mutated in-place)                           |
| `path`            | str                 | Current path in structure (e.g., "user.credentials.password") |
| `custom_patterns` | str \| dict \| None | Custom patterns (file path or dict)                           |

#### Internal Parameters

| Parameter      | Type                 | Description                                                                                                                                  |
| -------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `_field_tiers` | \_FieldTiers \| None | Pre-compiled tier patterns — loaded once, reused                                                                                             |
| `_depth`       | int                  | Recursion depth counter — checked against limit (50)                                                                                         |
| `_served`      | bool                 | The JSON is a response body: a credential-named value the sanitizer keeps or offers for review (`credential_value_action()`) is not reported |

**`_field_tiers` lifecycle:**

1. On first call (`_field_tiers=None`): loaded from `_compile_field_tiers(custom_patterns)`
1. Compilation keeps `auto_redact_patterns` and `flag_patterns` from `sensitive.json` (plus custom) as separate tiers —
   severity differs by tier (see the field-name severity model)
1. On recursive calls: passed through explicitly — avoids recompilation per field
1. Same compiled patterns used for every key in the entire JSON structure

**`_depth` lifecycle:**

1. Starts at 0 on the initial call
1. Incremented by 1 before each recursive call
1. Checked against limit (50) at the start of each call
1. If `_depth > 50`: return immediately (silently: the sanitizer's key rules stop at the same depth)
1. Prevents stack overflow from deeply nested or circular JSON

#### Recursion Logic

```python
def check_json_fields(data, location, findings, path="",
                      custom_patterns=None, _field_tiers=None, _depth=0, _served=False):
    if _depth > 50:
        return

    if _field_tiers is None:
        _field_tiers = _compile_field_tiers(custom_patterns)

    if isinstance(data, dict):
        for key, value in json_members(data):  # shadowed duplicates included
            current_path = f"{path}.{key}" if path else key
            # An identity field first (error), else the field tiers (error / warning / suppressed)
            if isinstance(value, str) and _identity_finding(key, value, custom_patterns):
                findings.append(Finding(severity="error", ...))
            elif isinstance(value, str) and value and not is_redacted(value, custom_patterns):
                classified = _classify_field_finding(key, value, _field_tiers)
                served_kept = _served and classified and classified[0] == "error" \
                    and credential_value_action(value) != "redact"
                if classified is not None and not served_kept:
                    severity, pattern = classified
                    findings.append(Finding(severity=severity, ...))
            # Recurse into nested structures
            if isinstance(value, (dict, list)):
                check_json_fields(value, location, findings, current_path,
                                  custom_patterns,
                                  _field_tiers=_field_tiers,
                                  _depth=_depth + 1, _served=_served)

    elif isinstance(data, list):
        for i, item in enumerate(data):
            if isinstance(item, (dict, list)):
                check_json_fields(item, location, findings, f"{path}[{i}]",
                                  custom_patterns,
                                  _field_tiers=_field_tiers,
                                  _depth=_depth + 1, _served=_served)
```

Key design decisions:

- **Pattern compilation is lazy**: Only compiled on first call, then reused
- **Depth limiting is defensive**: Protects against malicious or malformed JSON
- **Path tracking is informational**: Used in `Finding.field` for precise location

## Capture-Completeness Validation

Before sanitization, `analyze_capture_completeness()` (`validation/completeness.py`) inspects the raw HAR and reports
what the capture does and does not contain. It runs against the **raw** HAR — bloat filtering can remove the true first
entry, and "the first request" is the mid-session signal.

```python
def analyze_capture_completeness(har, custom_patterns_path=None) -> CaptureCompletenessReport
```

```python
@dataclass
class CaptureCompletenessReport:
    total_entries: int                            # Requests captured
    method_counts: dict[str, int]                 # Count per HTTP method
    unique_urls: int                              # Distinct request URLs
    set_cookie_responses: int                     # Responses carrying Set-Cookie (not proof of a session)
    first_request_session_cookies: list[str]      # Session cookies already on request #1
    credential_submission_counts: dict[str, int]  # Credential submissions per request URL (see Keys)
    redirect_stub_documents: list[str]            # Body-less documents small enough to be redirect stubs (no warning)
    warnings: list[CompletenessWarning]           # Gaps found (empty == complete)

    credential_submission_count: int  # property — total credential submissions
    complete: bool                    # property — no warnings
```

Six gaps are detected, each emitting a `CompletenessWarning(code, message, remedy)`:

| Code                           | Trigger                                                                                                                                                                                                 | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `mid_session_capture`          | Session cookie present on the **first** request                                                                                                                                                         | Browser was already logged in; the auth exchange predates the capture                                                                                                                                                                                                                                                                                                                                                                                              |
| `no_credential_submission`     | No credential submission, and no `POST`/`PUT`/`PATCH` request at all                                                                                                                                    | Nothing that could carry a login was recorded                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `single_credential_submission` | Exactly one credential submission in the capture                                                                                                                                                        | No deliberately refused login was recorded — how the device rejects bad credentials cannot be reconstructed later (CM2500 evidence: every login outcome is a 302 told apart by `Location` alone)                                                                                                                                                                                                                                                                   |
| `login_without_cookies`        | A `POST`/`PUT`/`PATCH` body login was submitted, and no cookie appears anywhere: no `Cookie` or `Set-Cookie` header, no request or response `cookies` entry, and `log.creator.name` is not `Playwright` | Browser developer-tools exports leave cookies out, and a session cookie the device sets at login is the session token a later analysis needs. Re-record with `har-capture get`, whose capture keeps them. Header-auth logins (Basic, Digest), URL credentials and files the capture window recorded never draw it: its HAR keeps every cookie, so none there means the device set none (the CMM catalog holds Playwright captures of cookieless form-login modems) |
| `no_root_request`              | No request in the capture addresses the device root (`http://host` or `http://host/`, query ignored, any method)                                                                                        | The landing reply a device is identified by was never recorded — the capture started at a deep link. Re-record from the bare address                                                                                                                                                                                                                                                                                                                               |
| `document_without_body`        | A 2xx `text/html` (or XHTML) response has no `content.text`, `content.size` is not `0`, and it is not a redirect stub                                                                                   | The page existed but its body was lost (size `-1` or unstored), so it cannot be read. Size `0` is a genuinely empty reply and does not warn                                                                                                                                                                                                                                                                                                                        |

A response whose `bodySize` is `0` received no bytes — a lost body keeps its real `bodySize` — so it is an empty reply,
not a gap, and does not warn. (Fleet: 6 such entries in 4 of 361 captures, none with a `Content-Length`.)

A body-less document whose `Content-Length` is 1–256 bytes is a **redirect stub** (a meta-refresh page the browser
leaves at once; 72–122 bytes on the SBG7400AC2). Its body is gone before any recorder can read it, so re-recording
cannot help: it is listed in `redirect_stub_documents` and does not warn. A body-less document with a larger, absent or
unparsable `Content-Length` still warns.

"First request" is resolved by `startedDateTime` when every entry carries one (index-tiebroken for same-millisecond
stamps), falling back to file order otherwise — foreign HARs are not guaranteed to be sorted, and the mid-session signal
depends on genuinely reading the earliest request.

A **credential submission** is a request carrying any of:

- a `POST`, `PUT` or `PATCH` body with a **non-empty** value under a password-shaped field name: the parsed `params`
  array, else the `text` read by its shape, not its declared type — a JSON object or array is walked by key through
  nested objects and arrays to `JSON_MAX_DEPTH` (50), any other text is read as urlencoded. Text that looks like JSON
  but does not parse is not read (`parse_qsl` would make field names out of its values). Only string values count: a
  boolean or number under such a key is a setting (`showPassword: true`), and a container is walked into;
- a base64 `user:pass` URL credential (`iter_url_credentials()`, every shape in
  [SANITIZATION_SPEC URL Sanitization](SANITIZATION_SPEC.md#url-sanitization)) or, on a sanitized file, an entry the
  `log._har_capture._sanitized_credentials` annotation lists (`annotated_url_credential_entries()`) — the sanitizer's
  `AUTH_` placeholder is not recognizable as a credential;
- a `Basic` or `Digest` `Authorization` value not seen on an earlier request. A browser resends the same Basic value on
  every request to the realm (9 of the 15 CMM fleet captures with Basic auth resend it 3×), while a refused attempt
  carries a different value.

Each request counts once, whichever of these it carries. Field names are matched against `password_fields.name_patterns`
in [`capture.json`](PATTERN_SPEC.md#capturejson--capture-settings-bloat-extensions-session-cookies-password-fields).
Every signal read survives sanitization — field names, whether a value is empty (the sanitizer keeps an empty value and
never empties one), the `Authorization` scheme, distinct header values (hashed one placeholder per value), and the
annotation — so the check reports the same gaps on raw and sanitized HARs; the `TestSanitizedParity` rows enforce it.
Two or more submissions suppress the single-submission warning: the tool cannot verify outcomes, so a repeat submission
is taken as the deliberate wrong-password attempt the contributor instructions call for. An empty password is not a
submission, so HNAP's first login phase (`LoginPassword: ""`, the challenge request) is not counted and its second phase
is.

**Why "no submission" also needs no write request.** Many logins cannot be read by field name: across the 480 CMM fleet
captures, 117 hold a `POST` but no readable submission — HNAP captures holding only the challenge phase (27), encrypted
`AuthData`/`EncryptData` form logins (19), encrypted LuCI forms (13). The packed `arguments` field (base64 `user:pass`,
posted beside an `ar_nonce`) is read by name through `password_fields.name_patterns`. A write request can carry a login
the tool cannot read (a JSON `PUT` login is one), so the no-submission gap is reported only when nothing in the capture
could have carried a login.

**Keys.** `credential_submission_counts` is keyed by the request URL with its query, fragment and userinfo dropped
(split by hand; `urlparse` raises on an unbalanced IPv6 bracket). Those parts can carry the credential itself, and `get`
prints the single-submission warning, which names the URL, for the raw capture.

**Accepted limits** (fleet counts over the 480 CMM captures):

- Basic/Digest values are told apart by value, so a file sanitized with static placeholders (`--salt none`, one
  `***AUTH***` for every value) counts every attempt as one — 0 fleet captures carry Basic auth under static
  placeholders (6 hashed, 9 raw). A Digest value differs on every request (its `uri`/`nc`/`response` change), so each
  request counts and the single-submission nudge never fires for Digest — 0 fleet captures use Digest.
- An HNAP capture whose challenge phase carries a value counts two submissions for one login, suppressing the nudge — a
  false negative costs a nudge, never evidence. 25 fleet captures do; 19 of them hold a `FIELD_` placeholder in place of
  the empty value, which the sanitizer does not write (it keeps an empty value on every route).
- XML and multipart bodies are not read (0 fleet XML login bodies); GET query-string passwords are not read (0 fleet).

Session cookies are matched by name against `session_cookies.name_patterns` in
[`capture.json`](PATTERN_SPEC.md#capturejson--capture-settings-bloat-extensions-session-cookies-password-fields),
case-insensitively and full-match. Cookie names are read from both the parsed `request.cookies` array and the raw
`Cookie` header, since HAR producers populate one, the other, or both.

**This layer warns only.** It never mutates or rejects a capture — HAR files are immutable evidence. A failure inside
the check is logged and degrades `completeness` to `None`; it never fails the capture.

### Where it runs

| Command                | Input analyzed                  | Output                                                  |
| ---------------------- | ------------------------------- | ------------------------------------------------------- |
| `har-capture get`      | Raw HAR, before bloat filtering | Summary + warnings after `CAPTURE COMPLETE`             |
| `har-capture sanitize` | The sanitized output file       | Summary + warnings after the compression line           |
| `har-capture validate` | Each file scanned               | Summary for an explicit file; warnings only for `--dir` |

`validate`'s closing `Summary: N errors, M warnings` counts PII findings only, since gaps never drive the exit code.
When gaps were printed it appends `(plus K capture-completeness gap(s), not counted)` so the line matches the output
above it.

`validate` suppresses the coverage block for `--dir` scans (the pre-commit context) so only actionable warnings appear.
The choice keys on invocation *mode*, not match count, so a `--dir` run renders identically whether it matches one file
or fifty. Completeness gaps are **never** counted as findings: they report missing evidence, not a leak, so exit codes
and `--strict` remain driven by PII findings alone.

Analysis works on sanitized files because sanitization redacts cookie *values* but preserves cookie *names*, and names
are all the mid-session check reads — so a contributor's sanitized `.har.gz` is still checkable at intake. `load_har()`
handles `.har` and `.har.gz` transparently and is shared with `validate_har()`.

**Why this exists:** a capture whose first request already carries a session cookie holds no login exchange, and an auth
config written from it rests on evidence that is not there. The login submission itself is kept because the capture
never collapses repeated requests — see [Capture Spec](CAPTURE_SPEC.md#filter-and-compress-filter_and_compress_har).

## Compressed-Artifact Freshness Check

`stale_compressed_sibling()` (`validation/artifacts.py`) compares a `.har` with its `.har.gz` sibling. Every har-capture
flow writes the `.gz` as a byte-for-byte gzip of the final `.har`, so any divergence means one member predates the
other's last edit. The failure it catches is a compressed artifact written before the interactive review scrubbed PII
from the `.har`, and the `.gz` is exactly the file contributors upload.

- `compressed_sibling_pair(path)` resolves the `(har, gz)` pair from either member; an incomplete pair returns `None`
- Divergent content (or an unreadable `.gz`) returns a human-readable problem description; a matching pair returns
  `None`
- The `validate` CLI runs the check for every listed file, deduplicating so a `--dir` scan that lists both members
  reports the divergence **once**, and counts a stale pair as an **error** (exit 1) — unlike completeness gaps, a stale
  `.gz` is a live PII-leak vector, not a coverage note

The review itself regenerates the `.gz` when it records its outcome (`record_review`, see
[SANITIZATION_SPEC](SANITIZATION_SPEC.md)), so this check is the backstop for artifacts produced outside that flow —
hand-edited files, older tool versions, interrupted runs.

## Sanitizer-Version Provenance Check

Every sanitized HAR records the producing release in `log._har_capture.sanitization.version`. `validate_har()` reports
one **warning** finding (location `Sanitization metadata`) when that version is below `MIN_SANITIZER_VERSION`
(`validation/provenance.py`): the capture carries output a later release corrected, and only a re-run from the raw
capture repairs it. A file that records no readable version is not reported — there is nothing to compare.

`MIN_SANITIZER_VERSION` is the oldest release whose sanitized output is current. A release that changes what the
sanitizer writes sets it to its own version in the release commit ([RELEASE](../RELEASE.md#pr-checklist-before-merge)).
It is a warning, not an error: the capture is not a leak, and `--strict` makes it fail a gate that wants it fixed.

## Unfinished-Review Check

A sanitized HAR records how the review of its flagged values ended (`log._har_capture.sanitization.review`, see
[SANITIZATION_SPEC](SANITIZATION_SPEC.md#pass-2-interactive-review)), how many values were flagged (`flagged_total`) and
how many were decided (`user_redacted`, `user_skipped`). `validate_har()` reports one **error** finding (location
`Sanitization metadata`, field `review`) when the outcome is `no_tty` or `cancelled` and at least one flagged value is
undecided — `flagged_total` less the two decided counts (`unreviewed_flagged()`, `validation/provenance.py`): nobody
decided those values, and every one is still in the file as captured.

| `review`               | Undecided values | Reported | Why                                                |
| ---------------------- | ---------------- | -------- | -------------------------------------------------- |
| `no_tty`, `cancelled`  | 1 or more        | error    | Nobody decided them                                |
| `no_tty`, `cancelled`  | 0                | no       | Nothing was left undecided                         |
| `completed`, `skipped` | any              | no       | Every value was decided, or kept by choice         |
| `none_flagged`         | any              | no       | Nothing was offered                                |
| (absent)               | any              | no       | No review recorded: a library caller that ran none |

It is an error, not a warning: the heuristic engine flags a credential it cannot be certain of rather than redact it
([ADR-12](../ARCHITECTURE_DECISIONS.md#adr-12-redaction-scope-is-anti-drift--redact-more-is-a-change-against-the-founding-contract)),
so an unreviewed file is where such a credential is, and a gate that reads it as clean passes the leak on. The
remediation is the review: run `har-capture sanitize` on the file from a terminal, where the same values are offered
again, or decide them in its review report and pass `--apply-review`
([SANITIZATION_SPEC](SANITIZATION_SPEC.md#pass-2-interactive-review)).

## CLI Command vs Pre-Commit Hook

### `har-capture validate` CLI Command

```bash
har-capture validate capture.har --patterns <domain|custom.json>
```

- Loads and validates a single HAR file
- Prints findings to stdout with severity, location, field, value
- Checks `.har`/`.har.gz` pair freshness (see above)
- Warns when a capture was sanitized by a release older than `MIN_SANITIZER_VERSION` (see above)
- A file it cannot read as a HAR — invalid JSON, JSON nested past the interpreter's recursion limit, a corrupt or
  truncated gzip, a field of the wrong type — is one `[ERROR] [file]` naming why, and the scan continues with the next
  file
- Exit code 0 if no findings, 1 if findings detected
- Supports custom patterns via `--patterns`
- `--keep-static-addresses` reports no MAC or IP address in a script, CSS or plain-text body; pass it for a file
  sanitized with the same option

### Pre-Commit Hook (Consumer Configuration)

Consumers who commit HAR files to their repositories can configure a pre-commit hook that calls `validate_har()`:

```yaml
# Example .pre-commit-config.yaml for consumer repos
- repo: local
  hooks:
    - id: check-har-secrets
      name: Check HAR files for secrets
      entry: har-capture validate --patterns base
      files: '\.har(\.gz)?$'
      types: [file]
```

This hook is not shipped with har-capture's own `.pre-commit-config.yaml` — it is an example configuration for
downstream consumers who store HAR files in version control.

Behavioral differences from CLI:

- Pre-commit runs on staged files only
- Non-zero exit blocks the commit
- Runs within the pre-commit framework's environment

## Redaction Integration

Before reporting a finding, validation checks whether the value is already redacted by delegating to `is_redacted()`
from `patterns/redaction.py`. If the value matches any redaction pattern (static placeholders, hash prefixes,
format-preserving patterns, or redaction indicators), the finding is suppressed.

See [Pattern Spec — Redaction Checking](PATTERN_SPEC.md#redaction-checking-redactionpy) for the full `is_redacted()`
check order and `allowlist.json` schema.

A file made with `sanitize --preserve-length` carries stand-ins that have no placeholder shape. Its record
(`log._har_capture.sanitization.stand_ins`) names them, and `validate_har` holds `stand_ins_scope` over that record, so
`is_redacted()`, `is_fully_redacted()` and `is_safe_value()` treat each as redacted. Nothing else vouches for a
stand-in: a file stripped of its record reports them as values
([Length-Preserving Stand-ins](SANITIZATION_SPEC.md#length-preserving-stand-ins---preserve-length),
[ADR-25](../ARCHITECTURE_DECISIONS.md#adr-25-a-length-preserving-stand-in-is-known-by-the-files-record-not-by-its-shape)).

## Pattern Relationship

### Shared Pattern Source

Both validation and sanitization load from `sensitive.json`:

```text
sensitive.json
├── headers.full_redact      → Used by: validation (check_headers)
│                                        sanitization (sanitize_header_value)
├── headers.cookie_redact    → Used by: validation (check_headers)
│                                        sanitization (sanitize_header_value)
├── headers.scheme_redact    → Used by: validation (check_headers)
│                                        sanitization (sanitize_header_value, scheme-preserving branch)
├── fields.auto_redact_patterns → Used by: validation (check_json_fields, check_post_data)
│                                           sanitization (is_sensitive_field)
├── fields.flag_patterns     → Used by: validation (check_json_fields and check_post_data on request
│                                        bodies; not on response bodies — see check_content)
│                                        sanitization (is_flaggable_field)
├── heuristics.detectors     → serial_number @ high confidence: validation (check_content vendor-serial scan)
│   (domain-merged)                        sanitization (redact_vendor_serials); all others: sanitization only
└── tagValueList.safe_values → Used by: sanitization only (pipe-delimited scanner)
```

Code-level detectors shared through `patterns/redaction.py` rather than a JSON file:

- `find_query_credential()` and `query_param_segment()` — URL query credentials. Used by validation (`check_url`,
  `check_query_string`) and sanitization (`_sanitize_url_query_params`, `_sanitize_query_string_array`, and
  `_scan_url_credentials` through `iter_url_credentials()`).
- `find_query_payload()` and `decode_base64_payload()` — base64-wrapped JSON and URL payloads, which are data rather
  than credentials. Used by validation (`check_url`, `check_query_string`, `check_content`) and sanitization
  (`_sanitize_url_query_params`, `_sanitize_query_string_array`, `_sanitize_body_text`).
- `decode_transport_body()` — a body's text, transport encoding undone. Used by validation (`validate_har`) and
  sanitization (`_sanitize_response_content`).
- `split_url_query()` / `url_query()` — a URL's raw query, split by hand. Used by validation (`check_url`) and
  sanitization (`_sanitize_url_query_params`, `_sanitize_url_path`, `iter_url_credentials`).
- `SERIAL_LABEL_RE` (from `sanitization/html.py`) — labeled serials. Used by validation (`check_content`), sanitization
  (pass 2) and `check_for_pii` (through `pii.json`'s mirrored `serial_number` regex).
- `MAC_RE` — MAC addresses in text. Used by validation (`check_content`), sanitization (`_sanitize_body_string`, HTML
  engine pass 1 and pipe-delimited values) and `check_for_pii` (through `pii.json`'s mirrored `mac_address` regex).
  `is_constant_mac()` — the broadcast and zero MACs neither tool treats as PII — is shared the same way.
- `IPV6_RE` with `is_ipv6_host_address()`, `PUBLIC_IP_RE`, `PRIVATE_IP_RE`, `EMAIL_RE` — addresses in text. Used by
  sanitization (HTML engine passes 4–6 and 11, and `_sanitize_body_string` for JSON values, JSON keys and text bodies),
  validation (`check_content`'s IPv6 scan) and `check_for_pii` (through `pii.json`'s mirrored `private_ip`, `public_ip`,
  `ipv6` and `email` regexes, skipping what the engines keep).
- `route_body()` / `parse_json_container()` — which engine a response body's text goes to, and whether text is JSON.
  Used by sanitization (`_sanitize_body_text`, `sanitize_post_data`) and validation (`check_content`, to check a
  JSON-routed body's fields; `check_post_data`). `JSON_MAX_DEPTH` bounds the key rules in both tools and in
  `check_for_pii`.
- `classify_identity_field()` — a serial or MAC under a key naming it. Used by sanitization (`_sanitize_json_recursive`)
  and, through `unredacted_identity()` (which also skips the sanitizer's own placeholders), by validation
  (`check_json_fields`) and `check_for_pii`.
- `URL_VALUED_HEADERS` — headers whose value is a URL. Used by validation (`validate_har`) and sanitization
  (`_sanitize_headers`).
- `certificate_name_macs()` with `CERTIFICATE_NAME_FIELDS` — the MACs in an entry's TLS certificate names. Used by
  sanitization (`_sanitize_security_details`) and validation (`check_security_details`).

### Validation-Only Patterns

These patterns are hard-coded in `secrets.py` and not shared with sanitization:

| Pattern       | Purpose                                     |
| ------------- | ------------------------------------------- |
| Netmask check | Suppress subnet masks in the public-IP scan |
| IP regex      | Detect public IPv4 in response content      |

### Sanitization-Only Patterns

These patterns are used only during sanitization:

| Source                                  | Purpose                                                                                                                           |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `pii.json`                              | PII detection patterns with replacement prefixes (HTML engine pass 0; `check_for_pii`, whose built-ins mirror the shared regexes) |
| Domain `heuristics.detectors`           | WiFi SSID, device name detection (EXCEPT high-confidence serial_number detectors, which validation shares — see above)            |
| Domain `heuristics.safe_value_patterns` | Domain-specific safe values                                                                                                       |
| HTML scanner passes                     | Password inputs, SSID fields (`html.py`); script variables a domain file names (`script_variables`)                               |

### Design Intent

Validation is intentionally simpler than sanitization:

- It doesn't need heuristics because it runs **after** sanitization — anything suspicious should already be caught
- It checks **field names** (which are structural and don't change) rather than analyzing **field values** heuristically
- It uses `is_redacted()` as the primary gate — if the value looks redacted, the finding is suppressed
- False positives in validation are preferable to false negatives — blocking a clean commit is annoying but safe;
  allowing a dirty commit is a PII leak

## Constraints / Invariants

1. **Validation runs after sanitization** — It checks sanitized output, not raw captures. Running validation on
   unsanitized HAR would produce overwhelming findings.
1. **Redacted values are always suppressed** — If `is_redacted(value)` returns True, no finding is generated. This is
   the contract between sanitization and validation.
1. **Depth limit prevents crashes** — `check_json_fields` caps recursion at 50 levels. Deeper content is skipped
   silently — no crash and no findings.
1. **Pattern compilation is done once** — `_field_tiers` is compiled on the first call to `check_json_fields` and reused
   across all recursive invocations and all entries; `validate_har` compiles the vendor-serial detectors once per file.
1. **Cookie data is classified one segment at a time** — `cookie_segment_actions()` is the rule both tools share (see
   Cookie headers above). A Set-Cookie made only of valid RFC 6265 attributes (`Secure; HttpOnly`, `SameSite=Lax`) and a
   valueless `Secure`/`HttpOnly`/`Partitioned` in a request `Cookie` are not flagged; every other cookie value that is
   not a placeholder is, whatever its name (`path=s3cr3t` in a request `Cookie` is a cookie).
1. **Severity is deterministic** — every finding's severity follows from which pattern matched, never from scoring:
   headers, auto-redact-tier field names, JSON identity fields, base64 credentials, and vendor-format serials are
   "error"; flag-tier field names, MAC/label-serial/IPv4/IPv6 content patterns are "warning"; factory-default usernames
   in flag-tier fields are suppressed. There is no confidence scoring in validation (unlike sanitization's heuristic
   engine).
1. **Empty values are skipped** — Empty header values, empty POST data values, and empty content are not flagged.
1. **Base64 detection is conservative** — `is_base64_credential()` requires valid base64 characters, canonical padding,
   a strict decode to UTF-8, and a colon with at least one character on each side (the split is at the first colon, so a
   password may itself contain colons). Random base64-looking strings that don't decode to `user:pass` format are not
   flagged, and neither is base64 of a JSON object or array or of a URL: that text always has a colon, and it is a
   payload, checked inside rather than reported whole.
