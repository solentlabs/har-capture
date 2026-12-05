# PII Categories

## Overview

har-capture sanitizes the following categories of personally identifiable information (PII) and sensitive data.

## Network Identifiers

### MAC Addresses

**Pattern:** `XX:XX:XX:XX:XX:XX` or `XX-XX-XX-XX-XX-XX` anywhere; under a JSON key naming a MAC (`CmMacAddress`,
`hw_addr`), bare `XXXXXXXXXXXX` and dotted `xxxx.xxxx.xxxx` too, and likewise in a TLS certificate's subject or issuer
name (`_securityDetails`: a cable modem certificate names the modem by its MAC). The broadcast and zero MACs are
protocol constants and stay.

**Examples:**

```text
AA:BB:CC:DD:EE:FF → 02:a1:b2:c3:d4:e5
00-11-22-33-44-55 → 02-7f-8e-9d-2c-01
```

**Format-preserving hash:**

- Uses locally administered bit (`02` first octet)
- Keeps the input's layout (separator and grouping) when salted; static mode writes `XX:XX:XX:XX:XX:XX`
- Preserves correlation across requests

### IP Addresses (Private)

**Pattern:** RFC 1918 private ranges

**Examples:**

```text
192.168.1.100   → 10.255.42.17
10.0.0.5        → 10.255.73.29
172.16.0.1      → 10.255.91.44
```

**Format-preserving hash:**

- Uses `10.255.x.x` range
- Maintains valid IP format
- Different IPs get different hashes

### IP Addresses (Public)

**Pattern:** Any non-private IPv4

**Examples:**

```text
8.8.8.8         → 192.0.2.42
1.1.1.1         → 192.0.2.73
203.0.113.5     → 192.0.2.91
```

**Format-preserving hash:**

- Uses RFC 5737 TEST-NET-1 range (`192.0.2.x`)
- Maintains valid IP format
- Safe for documentation/examples

### IPv6 Addresses

**Pattern:** Any IPv6 host address. The unspecified `::` and loopback `::1` are protocol constants and stay.

**Examples:**

```text
fe80::1                    → 2001:db8::a1b2:c3d4
2001:0db8::8a2e:0370:7334 → 2001:db8::e5f6:a7b8
```

**Format-preserving hash:**

- Uses RFC 3849 documentation range (`2001:db8::`)
- Maintains valid IPv6 format

## Personal Identifiers

### Email Addresses

**Pattern:** Standard email format

**Examples:**

```text
user@example.com     → user_a1b2c3d4@redacted.invalid
john.doe@company.org → john.doe_e5f6a7b8@redacted.invalid
```

**Format-preserving hash:**

- Preserves username structure
- Uses RFC 2606 `.invalid` TLD
- Safe placeholder domain

### Phone Numbers

**Pattern:** the number of a `tel:` URI is replaced; a US/CA number written with a separator, parentheses or a leading
`+` is offered for review, not replaced (a bare digit run is too often a counter or constant).

**Examples:**

```text
tel:+4915198765432  → tel:PHONE_a1b2c3d4   (replaced)
+1-555-123-4567     → offered for review
(555) 123-4567      → offered for review
555.123.4567        → offered for review
```

## Credentials

### Passwords  <!-- pragma: allowlist secret -->

**Locations:**

- Form data (`password`, `passwd`, `pwd` fields)
- HTTP Basic Auth headers
- JavaScript variables (`password`, `pwd`)
- JSON payloads

**Examples:**

```yaml
password=secret123     → password=PASS_a1b2c3d4  # pragma: allowlist secret
Authorization: Basic   → Authorization: Basic PASS_e5f6a7b8  # pragma: allowlist secret
var pwd = "hunter2"    → var pwd = "PASS_1a2b3c4d"  # pragma: allowlist secret
```

### Session Tokens

**Locations:**

- Cookies (`session`, `token`, `auth`)
- Authorization headers
- URL query parameters
- JSON Web Tokens (JWT)

**Examples:**

```yaml
Cookie: session=abc123      → Cookie: session=COOKIE_a1b2c3d4
Authorization: Bearer xyz   → Authorization: Bearer AUTH_e5f6a7b8
?token=def456               → ?token=FIELD_1a2b3c4d
```

### API Keys  <!-- pragma: allowlist secret -->

**Pattern:** Various formats (AWS, Stripe, etc.)

**Examples:**

```text
AKIAIOSFODNN7EXAMPLE     → APIKEY_a1b2c3d4  # pragma: allowlist secret
sk_live_abcd1234         → APIKEY_e5f6a7b8  # pragma: allowlist secret
```

## Device Identifiers

### Serial Numbers

**Pattern:** Various formats

**Examples:**

```text
SN1234567890                                → SERIAL_a1b2c3d4
S/N: AB-12345                               → S/N: SERIAL_e5f6a7b8
{"StatusSoftwareSerialNum": "4131N12345678"} → {"StatusSoftwareSerialNum": "SERIAL_c9d0e1f2"}
```

A JSON key naming a serial counts when its value is one token of five or more characters with a digit; labels and
placeholders (`Serial Number`, `-`) under such a key stay.

### Device Names

**Pattern:** Common naming patterns; a self-signed TLS certificate's name (`_securityDetails.subjectName`) is offered
for review at LOW confidence.

**Examples:**

```text
Johns-iPhone        → DEVICE_a1b2c3d4
MyLaptop-Home       → DEVICE_e5f6a7b8
SmartTV-LivingRoom  → DEVICE_1a2b3c4d
```

### WiFi SSIDs

**Pattern:** Detected in JavaScript, HTML

**Examples:**

```text
MyHomeWiFi      → SSID_a1b2c3d4
Apartment_5B    → SSID_e5f6a7b8
```

**Note:** Common SSIDs (xfinitywifi, etc.) are allowlisted

### WiFi Credentials  <!-- pragma: allowlist secret -->

**Locations:**

- JavaScript variables (`wifiPassword`, `wpaKey`)
- Configuration forms
- JSON payloads

**Examples:**

```yaml
wifiPassword: "secret"  → wifiPassword: "WIFIPASS_a1b2c3d4"  # pragma: allowlist secret
wpaKey: "hunter2"       → wpaKey: "WIFIPASS_e5f6a7b8"  # pragma: allowlist secret
```

## HTTP-Specific

### Sensitive Headers

**Always sanitized** (`sensitive.json` `headers`, names matched exactly):

- `Authorization`, `Proxy-Authorization` — a recognized scheme (`Basic`, `Bearer`, `Digest`, `NTLM`, `Negotiate`,
  `OAuth`) is kept, the credential after it redacted; an unknown scheme is redacted whole
- `Cookie`, `Set-Cookie`, `Set-Cookie2` — cookie names and Set-Cookie attributes kept, cookie values redacted
- `X-Auth-Token`, `X-API-Key`, `X-Session-ID`, `X-CSRF-Token` — redacted whole

**Examples:**

```yaml
Authorization: Bearer abc123           → Authorization: Bearer AUTH_a1b2c3d4
Cookie: session=xyz                    → Cookie: session=COOKIE_e5f6a7b8
Set-Cookie: sid=xyz; Path=/; HttpOnly  → Set-Cookie: sid=COOKIE_e5f6a7b8; Path=/; HttpOnly
```

### Sensitive Query Parameters

**Pattern:** the sensitive field names listed under [Form Fields](#form-fields)

**Examples:**

```text
?api_key=abc123           → ?api_key=FIELD_a1b2c3d4
?password=secret          → ?password=FIELD_e5f6a7b8
?oauth_token=xyz          → ?oauth_token=FIELD_1a2b3c4d
```

### Form Fields

**Sensitive field names** (`sensitive.json` `fields.auto_redact_patterns`): `password`, `passwd`, `pwd`, `pws`, `psk`,
`passphrase`, a word starting `pass`, `secret`, `token`, API/secret/access/private keys, `auth` names, and a name ending
in `credential` or `credentials`. Identity names (`username`, `login`, ...) are offered for review instead.

**Examples:**

```text
password=hunter2       → password=FIELD_a1b2c3d4
pws=s3cr3t             → pws=FIELD_e5f6a7b8
```

## Heuristic Detection

When enabled (`HeuristicMode.FLAG` or `HeuristicMode.REDACT`), har-capture also detects:

### Suspicious Strings

- Short base64-encoded strings (likely tokens)
- UUID-like patterns
- Long alphanumeric strings (40+ chars)
- Hex strings (32+ chars)

**Examples:**

```text
YWJjZGVmMTIzNDU2    → (flagged for review)
550e8400-e29b-41d4  → (flagged for review)
```

### Device-Specific Patterns

- Serial number patterns
- Model numbers
- MAC-like sequences

## Allowlist

Certain values are never redacted:

- Common WiFi SSIDs (xfinitywifi, etc.)
- Standard error messages
- Common placeholder values
- Reserved IP ranges already in use

See `src/har_capture/patterns/allowlist.json` for complete list.

## Customization

Add your own patterns using [Custom Patterns](CUSTOM_PATTERNS.md).

## See Also

- [Custom Patterns Guide](CUSTOM_PATTERNS.md) - Add organization-specific patterns
- [Correlation-Preserving Redaction](CORRELATION.md) - How hashing works
- [Interactive Sanitization](INTERACTIVE_SANITIZATION.md) - Review edge cases manually
