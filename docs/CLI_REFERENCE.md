# CLI Reference

## Commands

- [`get`](#get) - Capture HTTP traffic
- [`sanitize`](#sanitize) - Remove PII from HAR files
- [`validate`](#validate) - Check for PII leaks

______________________________________________________________________

## get

Capture HTTP traffic using a browser. **By default, the output is sanitized and compressed** - you get a single
`.sanitized.har.gz` file ready to share.

`get` is the default command — you can omit it when the first argument is a URL. The target may be a full URL
(`http://`/`https://`) or a bare hostname/IP; when the scheme is omitted, har-capture probes TCP `:80` and `:443` and
prefers HTTPS when its TLS handshake completes (see ADR-10).

### Basic Usage (get)

```bash
har-capture <TARGET> --patterns <DOMAIN>
har-capture get <TARGET> --patterns <DOMAIN>
```

### Arguments (get)

- `TARGET` - URL (`http://` or `https://`), bare hostname/IP, or `host:port`. Scheme is auto-detected when omitted.

### Options (get)

#### Output Options (get)

- `--output PATH` - Output file path (default: `<target>.har`)
- `--keep-raw` - Keep unsanitized `.har` file (deleted by default)
- `--no-sanitize` - Skip sanitization (not recommended)
- `--no-compress` - Skip compression

#### Capture Options (get)

- `--browser {chromium,firefox,webkit}` - Browser engine (default: chromium)

- `--wait-for-data / --no-wait-for-data` - Wait for async data to load on each page (default: enabled)

- `--minimal` - Minimal pre-flight for single-session devices (skips session check, probes, auth check, uses
  domcontentloaded, disables wait-for-data)

- `--username TEXT` - Username for HTTP Basic Auth

- `--password TEXT` - Password for HTTP Basic Auth

- `--login-strategy {form-cookie,query-token-cookie}` - Sign in before the browser opens, for a device that logs in
  through a page instead of HTTP Basic Auth. The credentials are read from the `HAR_CAPTURE_USERNAME` and
  `HAR_CAPTURE_PASSWORD` environment variables and nowhere else. Cannot be combined with `--username`/`--password`.

- `--login-option KEY=VALUE` - An option for the login strategy. Repeatable.

  | Strategy             | Does                                                                                 | Options                                                                                              |
  | -------------------- | ------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
  | `form-cookie`        | POSTs a login form; the cookies the device sets become the session                   | `path` (required), `user_field` (`username`), `pass_field` (`password`), `field.NAME=VALUE` (extras) |
  | `query-token-cookie` | GETs a URL whose query holds `base64(user:password)`; the response body is the token | `path`, `param`, `cookie` (all required), `cookie_path` (`/`)                                        |

  The login runs outside the browser, so the credentials and the login request are not in the recorded HAR; the session
  cookie appears on the requests after it. See
  [Capture Spec — Login Strategies](specs/CAPTURE_SPEC.md#login-strategies).

#### Sanitization Options (get)

- `--no-sanitize` - Skip automatic sanitization (keep the raw capture)
- `--patterns NAME|PATH` - **Required.** Pattern domain name (e.g. `network-device`), `base` for universal PII only, or
  a custom JSON path. Repeatable. Run `har-capture patterns` to list available domains.

Auto-sanitization after capture uses a random salt. To control the correlation salt, capture with `--no-sanitize` and
run `har-capture sanitize --salt ...` separately. Interactive review of flagged values is always enabled after capture;
without a terminal it is not prompted — the file records `review: no_tty`, a warning names the flagged count, and no
report file is written (the raw capture never persists).

### Examples (get)

```bash
# Basic capture (outputs: example.com.sanitized.har.gz)
har-capture get https://example.com --patterns base

# The 'get' is optional — a bare 'har-capture <target>' infers it
har-capture https://example.com --patterns base

# Bare hostname — scheme auto-detected (HTTPS preferred when reachable)
har-capture get 192.168.100.1 --patterns network-device

# Custom output path
har-capture get http://192.168.1.1 --output modem.har --patterns network-device

# Keep raw unsanitized file for debugging
har-capture get https://example.com --keep-raw --patterns base

# Disable async data wait for faster capture of simple sites
har-capture get https://example.com --no-wait-for-data --patterns base
```

### Pre-flight Checks (get)

Before launching the browser, `get` runs two checks (skipped with `--minimal`):

1. **Connectivity** — validates the target is reachable. If the target lacks a scheme, har-capture probes TCP `:80` and
   `:443` to pick HTTP vs HTTPS (HTTPS wins when its TLS handshake completes); explicit schemes bypass this and are used
   as given.

1. **Session check** — warns when the device serves a data page without asking for a login, then continues:

   > WARNING: The device served a data page without asking for a login. If it has no login, this is expected. If it has
   > one, a session is still open (from another browser or tab on this machine, or the same IP): log out of the device
   > first, or the capture will not contain the login.

   **Resolution:** for a device with no login, nothing. For a device with a login, close the capture, log out from the
   other browser or tab (or wait for the session to expire, or reboot the device), and capture again.

### Default Workflow (get)

1. Captures all HTTP traffic to a raw `.har` file
1. Sanitizes PII → creates `.sanitized.har`
1. Compresses → creates `.sanitized.har.gz`
1. Deletes intermediate files (raw and uncompressed sanitized)

Use `--keep-raw` to preserve the original unsanitized file.

______________________________________________________________________

## sanitize

Remove PII from HAR files.

### Basic Usage (sanitize)

```bash
har-capture sanitize INPUT.har --patterns network-device
```

### Arguments (sanitize)

- `INPUT` - HAR file to sanitize

### Options (sanitize)

#### Output Options (sanitize)

- `--output PATH` - Output file path (default: `INPUT.sanitized.har`)
- `--compress` - Compress output to `.har.gz`
- `--compression-level INT` - Compression level 1-9 (default: 9, max compression)

#### Sanitization Options (sanitize)

- `--salt TEXT` - Consistent salt for correlation (default: random)
- `--no-salt` - Use static placeholders instead of salted hashes
- `--patterns NAME|PATH` - **Required.** Pattern domain name (e.g. `network-device`), `base` for universal PII only, or
  a custom JSON path. Repeatable. Run `har-capture patterns` to list available domains.
- `--report PATH` - Save the sanitization report to a JSON file, or write it to standard output with `-` (every message
  then goes to standard error). The report holds the flagged values as captured: prefer `-` where nothing should reach
  disk.
- `--apply-review PATH` - Decide the flagged values from a review report instead of prompting: a file, or standard input
  with `-`. In the report, set each item's `status` to `user` (redact it) or `skipped` (keep it). A value left
  `flagged`, or missing from the report, fails the run (exit 1) and comes back in a report: on standard output when the
  decisions came from standard input.
- `--keep-static-addresses` - Leave MAC and IP addresses alone in JavaScript, CSS and plain-text response bodies (the
  example addresses in help text). Off by default; use it only for static assets, and pass it to `validate` too. See
  [Sanitization Spec — Static assets](specs/SANITIZATION_SPEC.md#static-assets-and-example-addresses).

Interactive review of flagged values is always enabled. If no TTY is available, nobody is asked: the sanitized file
records `review: no_tty`, a warning names the flagged count as the last line of output (after the coverage summary, so a
`tail` keeps it), and no report is written unless `--report` asks for one (`--report -` puts it on standard output);
`validate` then fails that file until its flagged values are decided, from a terminal or with `--apply-review`. Every
run records how its review ended in `log._har_capture.sanitization.review`.

#### Size Limits

- `--max-size INT` - Maximum HAR size in MB (default: 100)

### Examples (sanitize)

```bash
# Basic sanitization
har-capture sanitize capture.har --patterns network-device

# Custom output with compression
har-capture sanitize capture.har --output clean.har --compress --patterns network-device

# Generate sanitization report
har-capture sanitize capture.har --report report.json --patterns network-device

# Consistent salt for correlation across files
har-capture sanitize capture.har --salt my-debug-key --patterns network-device

# Static placeholders (no correlation)
har-capture sanitize capture.har --no-salt --patterns network-device

# Custom patterns
har-capture sanitize capture.har --patterns modem_patterns.json

# Allow larger files
har-capture sanitize capture.har --max-size 500 --patterns network-device

# Faster compression (lower ratio)
har-capture sanitize capture.har --compress --compression-level 6 --patterns network-device
```

### Interactive Review (sanitize)

Interactive review is always enabled. After sanitization, suspicious values that don't match standard patterns (WiFi
SSIDs, device names, custom credentials) are presented for review.

- **TTY available**: Interactive table where you select values to redact
- **No TTY (CI/CD)**: Flagged values written to a JSON report file

See [Interactive Sanitization Guide](INTERACTIVE_SANITIZATION.md) for details.

______________________________________________________________________

## validate

Check HAR files for PII leaks.

### Basic Usage (validate)

```bash
har-capture validate INPUT.har --patterns network-device
```

### Arguments (validate)

- `INPUT` - HAR file or directory to validate

### Options (validate)

#### Validation Options

- `--dir PATH` - Validate all `.har` files in directory
- `--recursive` - Recursively scan subdirectories
- `--strict` - Fail on warnings (not just errors)
- `--keep-static-addresses` - Do not report MAC and IP addresses in JavaScript, CSS and plain-text response bodies. Pass
  it for a file sanitized with the same option.
- `--patterns NAME|PATH` - **Required.** Pattern domain name (e.g. `network-device`), `base` for universal PII only, or
  a custom JSON path. Repeatable. Run `har-capture patterns` to list available domains.

### Examples (validate)

```bash
# Validate single file
har-capture validate capture.har --patterns network-device

# Validate all HAR files in directory
har-capture validate --dir ./captures --patterns network-device

# Recursive validation
har-capture validate --dir ./captures --recursive --patterns network-device

# Strict mode - fail on warnings
har-capture validate capture.har --strict --patterns network-device

# Custom patterns
har-capture validate capture.har --patterns custom.json
```

### Exit Codes (validate)

- `0` - No PII found (or warnings only in non-strict mode)
- `1` - PII found, flagged values nobody reviewed (the file records `review: no_tty` or `cancelled`), or validation
  error
- `2` - File not found or invalid arguments

______________________________________________________________________

## Global Options

Available for all commands:

- `--help` - Show help message
- `--version` - Show version number
- `-v, --verbose` - Verbose output
- `-q, --quiet` - Suppress non-error output

______________________________________________________________________

## Examples by Use Case

### Support Diagnostics (validate)

User captures and sanitizes HAR file for support ticket:

```bash
# User runs this
har-capture get https://myapp.example.com --patterns base

# Outputs: myapp.example.com.sanitized.har.gz
# User attaches to support ticket
```

### Automated Testing (validate)

Generate sanitized test fixtures:

```bash
# Capture raw, then sanitize with a consistent salt for reproducible output
har-capture get https://api.example.com --no-sanitize --output api_test.har --patterns base
har-capture sanitize api_test.har --salt test-fixture-key --patterns base
```

### Batch Processing (validate)

Sanitize multiple HAR files:

```bash
# Validate all files first
har-capture validate --dir ./raw_hars --recursive --patterns network-device

# Sanitize each file
for file in ./raw_hars/*.har; do
  har-capture sanitize "$file" --compress --patterns custom.json
done
```

### Security Review (validate)

Check for PII leaks before sharing:

```bash
# Strict validation
har-capture validate capture.har --strict --patterns network-device

# If clean, compress and share
gzip capture.har
```
