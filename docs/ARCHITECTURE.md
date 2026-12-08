# Architecture

## What har-capture Is

har-capture is a **domain-agnostic** PII sanitization library for HAR files, with an optional browser capture layer and
CLI.

```mermaid
graph TD
    api --> core
    cli --> capture
    cli --> core
    capture --> core

    api["<b>Python API</b><hr/>• Sanitize HAR files<br/>• Validate for PII leaks<br/>• Sanitize HTML content"]
    cli["<b>CLI</b><hr/>• Capture from device<br/>• Sanitize existing HAR<br/>• Validate for PII leaks<br/>• List available domain patterns"]
    capture["<b>Capture</b> (optional)<hr/>• Playwright browser recording<br/>• Async XHR/fetch tracking<br/>• Cookie + storage snapshot"]

    subgraph core[Core Library]
        sanitization["<b>Sanitization</b><hr/>• HAR engine<br/>• HTML engine<br/>• Heuristic engine<br/>• Format-preserving hasher"]
        validation["<b>Validation</b><hr/>• PII leak detection<br/>• Capture-completeness check<br/>• Pre-commit hook for consumers"]
        patterns["<b>Patterns</b><hr/>• Universal PII + field rules<br/>• Redaction allowlists<br/>• Domain extension point"]
        sanitization --> patterns
        validation --> patterns
    end
```

The core library knows how to find and redact universal PII — MAC addresses, IP addresses, emails, passwords, session
tokens, serial numbers. It has no knowledge of any particular device or application.

Domain-specific knowledge — what values are safe, what patterns indicate sensitive data in a particular product's web
interface, how to parse vendor-specific HTML structures — lives in **domain pattern files** loaded at runtime and merged
with core patterns. A consumer like cable_modem_monitor ships its own pattern file and gets domain-tuned sanitization
without har-capture carrying any product-specific code.

## Design Constraints

1. **Domain-agnostic core.** Someone sanitizing a printer admin panel, an IoT hub, or a SaaS dashboard gets the same
   quality of sanitization — without carrying product-specific baggage.

1. **Extensible via data, not code.** Adding support for a new product category requires a JSON file, not code changes.
   Consumers bring their own domain knowledge through pattern files.

1. **Safe by default, tunable with domain knowledge.** Without domain patterns, the engine is conservative — it may flag
   more values for review. With domain patterns, it knows which values are safe and which HTML structures to scan,
   reducing noise.

1. **Correlation-preserving.** Redacted values use format-preserving salted hashes so the same MAC address always maps
   to the same placeholder digits within a session — each occurrence in the layout it was written in — preserving the
   ability to trace behavior across requests.

1. **PII never persists on disk unsanitized.** Raw captures go to temp files, get sanitized immediately, and the temp
   file is deleted. Even on crash — or when sanitization fails, which keeps the temp file and names it rather than lose
   the capture — the raw HAR lives in `/tmp`, not the user's working directory.

1. **Record, don't interpret.** Capture keeps everything that lets a consumer reconstruct the target's behavior —
   handshakes, salts, auth exchanges, redirects, cookies, script globals — and is permissive about what it accepts
   (self-signed certificates, legacy TLS, malformed headers). Between failing fast and capturing with a warning, capture
   wins: a noisy HAR is debuggable, a silently missing exchange is not. Derived output states evidence ("POST /login
   with fields `username`, `password`; response sets cookie `session`"), never a classification ("form-post auth"); a
   feature that must recognize a pattern to work belongs in the consumer that reads the capture.

## Code Organization

The Design Constraints above govern *what* the system does. The principles below govern *where the logic lives*. They
are hard constraints — when in doubt, the principle wins over convenience.

1. **Separation of concerns is non-negotiable.** Each top-level package does one thing: `patterns/` loads and merges
   patterns; `sanitization/` removes PII; `capture/` records traffic; `validation/` checks results; `cli/` wires
   commands. No module reaches across package boundaries.

1. **DRY is non-negotiable.** Duplicated pattern loading, redaction checks, or detection logic are architecture bugs,
   not tech debt. If the same logic appears in 2+ places, extract a shared helper.

1. **The core library has no CLI dependency.** `cli/` is a thin wrapper over the library. API consumers
   (`sanitize_har_file()`, `validate_har()`, etc.) never import from `cli/`. If a CLI command requires non-trivial
   logic, the logic belongs in the library — the CLI invokes it.

1. **New features are additive.** Adding a domain pattern, heuristic detector, PII pattern, or scanner pass should be a
   new JSON file or registration, not a modification to existing code. If a feature requires editing unrelated modules,
   the abstraction is wrong.

The package layout that enforces this:

```text
src/har_capture/
├── patterns/      # Pattern loading, merging, redaction checking, hashing
│   └── domains/   # Built-in domain pattern files (network_device.json)
├── sanitization/  # HAR engine, HTML engine, heuristic engine
├── capture/       # Playwright recording, wait-for-data (optional dep); login strategies (login.py)
├── validation/    # PII leak detection + capture-completeness for pre-commit and CLI
└── cli/           # Typer commands (get, sanitize, validate, patterns)
```

## Capture Pipeline

Capture is user-driven: the user launches a browser, interacts with the target site naturally (login, navigate pages),
and closes the browser when done. har-capture records everything and sanitizes the result.

### Default Workflow

The default path minimizes pre-flight HTTP requests so the tool works with session-constrained devices (see
[ADR-2](ARCHITECTURE_DECISIONS.md#adr-2-minimal-pre-flight-in-interactive-mode)).

```mermaid
graph TD
    start([har-capture URL]) --> browser_check{Browser installed?}
    browser_check -->|No| install[Prompt install ~150MB]
    install --> conn
    browser_check -->|Yes| conn

    conn[Connectivity Check<br>1 GET → validate reachability]
    conn --> session[Session Check<br>1 GET → warn if data served without login]
    session --> has_creds{Credentials provided?}

    has_creds -->|No| launch[Launch Browser<br>Clean context: empty storage_state]
    has_creds -->|Yes| probe[Auth Probe<br>1 GET → capture 401 headers]
    probe --> launch

    launch --> goto{page.goto networkidle<br>15s timeout}
    goto -->|Resolves| user[User interacts<br>Login, navigate, close browser]
    goto -->|Timeout| fallback[Auto-fallback to domcontentloaded<br>Disable wait-for-data]
    fallback --> user
    user --> process

    subgraph process[Post-Capture Processing]
        direction TB
        meta[Inject metadata + pre_capture_cookies] --> strip[Strip browser-internal entries<br>chrome:// etc.]
        strip --> complete[Completeness check<br>mid-session? any login submitted? refused login? root requested? bodies stored?]
        complete --> sanitize[Pass 1: Auto-sanitize PII]
        sanitize --> filter[Filter bloat file types]
        filter --> compress[Gzip compress]
        compress --> cleanup[Delete temp files]
        cleanup --> review[Pass 2: Interactive review<br>rewrites .sanitized.har + regenerates .gz]
    end

    process --> done([.sanitized.har.gz])
```

**Pre-flight HTTP requests:** 2 (no credentials) or 3 (with `--username`/`--password`).

### Workflow with `--minimal`

For devices that allow only one concurrent session (e.g., Compal CH7465MT), `--minimal` skips probes and auth detection,
defers the connectivity check into `capture_device_har()`, and uses a lenient page load strategy.

```mermaid
graph TD
    start(["har-capture URL --minimal"]) --> browser_check{Browser installed?}
    browser_check -->|No| install[Prompt install]
    install --> conn
    browser_check -->|Yes| conn

    conn["Connectivity Check<br>1 GET inside capture_device_har()"]
    conn --> launch["Launch Browser<br>domcontentloaded strategy<br>wait-for-data disabled"]
    launch --> user[User interacts<br>Login, navigate, close browser]
    user --> process[Post-Capture Processing]
    process --> done([.sanitized.har.gz])
```

**Pre-flight HTTP requests:** 1 (connectivity check runs inside `capture_device_har()` rather than as a separate CLI
phase).

### Why Probes Are Not Default

Pre-capture probes (auth challenge, HEAD support, ICMP) capture metadata that Playwright would otherwise suppress when
`http_credentials` is set. In interactive mode without credentials, the browser handles auth dialogs natively and the
full HTTP exchange (including 401 responses) is recorded in the HAR. Probes auto-run only when the user provides
`--username`/`--password`, which triggers Playwright's `http_credentials` and suppresses the 401. See
[ADR-3](ARCHITECTURE_DECISIONS.md#adr-3-probes-are-opt-in-diagnostics).

### Browser Capture Detail

The core Playwright session. Key design decisions:

- **Clean context**: `storage_state={"cookies": [], "origins": []}` forces an empty cookie jar — no inherited session
  cookies or credentials
- **Temp file**: Raw HAR (containing PII) is written to `/tmp` via `mkstemp()`, never to the user's working directory
- **Embedded content**: Response bodies are embedded in the HAR — text as text, anything the recorder does not store as
  text (binary, and some text types) base64 with `encoding: base64`
- **Service worker blocking**: Prevents cached responses from interfering
- **HTTPS tolerance**: Self-signed/expired device certificates accepted

**Wait-for-data**: An init script monkey-patches `XMLHttpRequest.send` and `window.fetch` to track in-flight requests
via `window.__harCapturePendingRequests`. After each navigation, the system polls this counter until 2 seconds of
network silence (vs Playwright's 500ms `networkidle`). A `framenavigated` event listener ensures async data completes
before page transitions. Disabled in `--minimal` mode for devices with persistent connections.

**State capture**: After navigation, cookies (`context.cookies()`), localStorage (`context.storage_state()`), and
sessionStorage (JS evaluation) are captured and injected into the HAR as `_har_capture` metadata. Context-level browser
events that matter for downstream analysis are also surfaced under `_solentlabs`: `pre_capture_cookies` for
clean-session auditing, `popups` when the device opens a new page, interactive JavaScript `dialogs` when a headed
user-driven capture resolves a native `alert` / `confirm` / `prompt` in the browser UI, and `downloads` (filenames only)
when the user downloads a file during the session.

**Error recovery**: Missing browser executables and system dependencies are detected by pattern matching, fixed
automatically (reinstall), and retried once.

See [Capture Spec](specs/CAPTURE_SPEC.md) for full details (context config, wait-for-data mechanism, timing constants,
timeout vs interactive mode).

### Post-Capture Processing

After the browser closes: metadata injection (probes, cookies, storage, tool version, `_solentlabs.pre_capture_cookies`,
`_solentlabs.popups`, `_solentlabs.dialogs`, `_solentlabs.downloads`) → browser-internal entry stripping (`chrome://`
etc. — never device evidence, and `chrome://fileicon` URLs leak local paths) → completeness check → sanitization (Pass
1\) → bloat filtering (file type only; repeated requests are kept) → gzip compression → temp file cleanup → interactive
review (Pass 2), which rewrites the `.sanitized.har` **and regenerates the `.har.gz`** so the upload artifact can never
go stale relative to the reviewed file. Browser downloads are saved out of Playwright's ephemeral artifacts directory
into `<output-stem>_downloads/` before the context closes — raw device output, NOT sanitized, and announced as such.

The raw temp file is deleted, ensuring PII doesn't persist on disk — except when sanitization fails, when it is the only
copy of the capture and is kept in the temp dir and named in the error. See
[Capture Spec](specs/CAPTURE_SPEC.md#post-capture-processing) for the full processing pipeline and file cleanup rules.

**Completeness check**: a HAR that omits the auth exchange still looks structurally complete, so
[`analyze_capture_completeness()`](specs/VALIDATION_SPEC.md#capture-completeness-validation) reports what the capture
does and does not contain — warning when a session cookie on the first request shows recording began mid-session, when
nothing that could carry a login was captured at all, when exactly one credential submission was captured (no
deliberately refused login on file), when the device root was never requested, and when an HTML document response has no
stored body. It runs on the raw HAR (bloat filtering can drop the true first entry) and **only warns**: captures are
immutable evidence, so nothing is mutated or rejected.

## Sanitization Pipeline

A HAR file flows through the system in two passes:

```mermaid
graph TD
    subgraph patterns[Pattern Loading]
        core[Core Patterns] --> merged[Merged Config]
        domain[Domain File] --> merged
    end

    merged --> pass1

    subgraph pass1[Pass 1: Sanitize]
        direction TB
        entry[For each entry]
        entry --> headers[Headers → redact sensitive]
        entry --> cookies[Cookies → redact values]
        entry --> post[POST data → redact fields]
        entry --> urls[URLs → redact query params]
        entry --> resp[Response → content engine]
        resp --> pii[PII patterns → regex replace]
        resp --> html[HTML engine → structural parse]
        resp --> heur[Heuristics → flag suspicious]
    end

    raw[Raw HAR] --> pass1
    pass1 --> pass1b[Pass 1b: Propagate<br>Replace already-redacted values on unlabeled surfaces]
    pass1b --> pass1d[Pass 1d: Flag<br>A redacted network name or passphrase still readable elsewhere]
    pass1d --> sanitized[Sanitized HAR]
    sanitized --> pass2[Pass 2: Interactive Review<br>Show flagged → user selects → apply redactions]
```

**Pass 1** auto-sanitizes each entry: headers, cookies, POST data, query strings, URL paths, then response content —
transport encoding undone first, then dispatched — JSON traversal for text that parses as JSON whatever its type, else
by mime type, or sniffed when the type says nothing, to the HTML engine or string pattern matching
([SANITIZATION_SPEC](specs/SANITIZATION_SPEC.md#response-content-dispatch)).

**Pass 1b** sweeps the whole HAR once after every entry is done, replacing any remaining verbatim occurrence of an
already-redacted value with the placeholder that value was assigned. This catches secrets on surfaces that carry no
field name to match — most commonly a URL path segment. It adds no detection of its own; eligibility is a
collision-safety test on values Pass 1 already redacted.

**Pass 1d** looks once more for each network name and Wi-Fi passphrase the run redacted. A copy that is still readable —
no rule named it, and the value is too short or word-shaped for the Pass 1b sweep — is flagged for review, never
replaced unasked
([SANITIZATION_SPEC](specs/SANITIZATION_SPEC.md#pass-1d-surviving-copies-of-a-network-name-or-passphrase)).

**Placeholders or stand-ins.** By default a replaced value becomes a placeholder whose shape says it is redacted
(`WIFI_<hash>`, `10.255.x.x`). `sanitize --preserve-length` writes a stand-in of the value's byte length and character
classes instead, so a capture served back as the device keeps every page's length, and records the stand-ins in the
file, where the tools look them up
([SANITIZATION_SPEC](specs/SANITIZATION_SPEC.md#length-preserving-stand-ins---preserve-length)).

**Pass 2** presents flagged values for interactive review (TTY); without a terminal nobody is prompted. User-selected
redactions replace every copy of a value inside string values — escaped and percent-encoded forms too — using the same
session salt, and the sanitized file records how the review ended (`sanitization.review`, see ADR-6).

See [Sanitization Spec](specs/SANITIZATION_SPEC.md) for the full entry point signatures, per-field logic, and two-pass
model.

## How Domain Knowledge Plugs In

The pattern system is how har-capture stays domain-agnostic while supporting domain-specific sanitization. Core pattern
files (`pii.json`, `sensitive.json`, `allowlist.json`) ship with the package and handle universal PII. Domain files
(loaded via `--patterns`) add device-specific knowledge — safe values, heuristic detectors, HTML scanner config,
additional PII patterns — and are merged on top of core at load time. Lists extend, dicts update.

This means a consumer like cable_modem_monitor ships its own pattern file and gets domain-tuned sanitization without
har-capture carrying any modem-specific code. Consumers can layer multiple `--patterns` arguments for incremental
customization.

**Confidence boundary:** Domain `pii.patterns` entries run as Pass 0 auto-redaction — they must have 100% confidence
(zero false positives). Domain `heuristics.detectors` entries flag values for interactive review and can tolerate lower
confidence. When a domain-specific pattern cannot guarantee zero false positives, it belongs in `heuristics.detectors`,
not `pii.patterns`.

A third home exists for rules that key on **markup structure** rather than value shape — the structural label/value
patterns behind HTML pass 7c. These live as compiled patterns in `sanitization/html.py` rather than in `pii.json` for
two reasons: the Pass 0 generic replacer substitutes the whole match, which would flatten the label markup these rules
deliberately preserve; and `validate` and `check_for_pii` **import** them, which is what keeps the three detection paths
from diverging. They meet the same 100%-confidence bar as `pii.patterns` — measured, not asserted, against every
committed fleet capture. See
[ADR-14](ARCHITECTURE_DECISIONS.md#adr-14-structural-position-not-value-shape-identifies-a-labeled-credential).

**Two extension points, one policy.** The file-based `--patterns` flow above is the *static* extension point: merge
happens once at load time and the merged set is cached. A *dynamic* extension point also exists for library callers that
only know their pattern list at runtime — `sanitize_post_data(..., custom_patterns=...)` and
`sanitize_html(..., custom_patterns=...)` accept the same dict schema and apply it as a per-call override via a
`ContextVar`. The ContextVar is read by `is_sensitive_field` / `is_flaggable_field` at every detection site, so
field-name extensions reach form params, JSON/XML bodies, and inline-script scanners without any signature plumbing. The
override is thread- and asyncio-scoped, additive to built-ins, and never mutates module state — independent callers with
different extensions do not observe each other's patterns. This is the mechanism cable_modem_monitor uses to pass
per-device credential field names not yet in the built-in set, without editing the universal `sensitive.json`.

See [Pattern Spec](specs/PATTERN_SPEC.md) for file schemas, merge semantics, and the loader/cache architecture;
[Sanitization Spec](specs/SANITIZATION_SPEC.md) for the ContextVar scope; and
[Custom Patterns Guide](CUSTOM_PATTERNS.md#extending-sensitive-field-detection) for the user-facing recipe.

## Functional Specs

Detailed specs for each subsystem:

| Spec                                            | Covers                                                                                     |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------ |
| [Capture Spec](specs/CAPTURE_SPEC.md)           | Playwright session, wait-for-data, browser state, workflow phases, post-capture processing |
| [Sanitization Spec](specs/SANITIZATION_SPEC.md) | HAR/HTML/heuristic engines, two-pass model, scanner pipeline, format-preserving hasher     |
| [Pattern Spec](specs/PATTERN_SPEC.md)           | Pattern file schemas, domain files, merge order, loader/cache                              |
| [Validation Spec](specs/VALIDATION_SPEC.md)     | PII leak detection, check functions, redaction recognition, pre-commit hook                |
