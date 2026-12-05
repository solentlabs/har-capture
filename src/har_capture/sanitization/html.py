"""HTML sanitization utilities.

This module provides PII removal from HTML content with ZERO external
dependencies (stdlib only). Designed for sanitizing device web interface
HTML before inclusion in diagnostics or fixture files.

PII Categories Removed:
    - MAC addresses (all formats)
    - Serial numbers
    - Account/Subscriber IDs
    - Private/Public IP addresses (except common gateway IPs)
    - IPv6 addresses
    - Passwords and passphrases
    - Session tokens and cookies
    - CSRF tokens
    - Email addresses
    - Config file paths (may contain ISP/customer info)
    - WiFi credentials in JavaScript variables
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import re
from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast

from har_capture.patterns import (
    Hasher,
    compile_pattern,
    is_allowlisted,
    load_allowlist,
    load_pii_patterns,
    load_sensitive_patterns,
)
from har_capture.patterns.loader import DEDICATED_PASS_PATTERNS, compile_script_variables
from har_capture.patterns.redaction import (
    EMAIL_DOMAIN,
    EMAIL_LOCAL_PART,
    IPV6_RE,
    JSON_MAX_DEPTH,
    MAC_RE,
    PRIVATE_IP_RE,
    PUBLIC_IP_RE,
    credential_value_action,
    ipv6_host_spans,
    is_constant_mac,
    is_dash_glued_version,
    is_ipv6_host_address,
    is_redacted,
    is_stand_in,
    iter_emails,
    luhn_valid,
    route_body,
    sub_emails,
    unredacted_identity,
)

if TYPE_CHECKING:
    from typing import Any

    from har_capture.sanitization.collector import RedactionCollector
    from har_capture.sanitization.report import ConfidenceLevel, HeuristicMode
else:
    from har_capture.sanitization.collector import RedactionCollector
    from har_capture.sanitization.report import ConfidenceLevel, HeuristicMode


# Serial number pattern for pipe-delimited values (SN-XXXXX, S/N-XXXXX)
# Requires a separator (- or _) after the prefix to avoid false positives on
# SNMP-related values like SNMPv3Auth, SNMPCommunityString, etc.
_PIPE_SERIAL_RE = re.compile(r"^(?:SN|S/N|S-N)[-_][A-Za-z0-9]{5,}$", re.IGNORECASE)

# Already-redacted hash pattern for pipe-delimited values (MAC_a1b2c3d4, SERIAL_deadbeef)
_ALREADY_REDACTED_HASH_RE = re.compile(r"^[A-Z_]+_[a-f0-9]{8}$")


# The attributes inside a tag: an attribute's quoted value (a quote right after
# `=`, JS-escaped `\"` included) may hold `<` or `>` (an
# `onkeyup="if(v.length<8)…"` handler); anything else stops at either, and at
# a quote. A quote opens a value only right after `=`, so script is not read as
# a tag: a `'<input …'` string in script cannot start a match that pairs the
# code's string quotes and walks on to a later `value=`. Unquoted values may
# hold anything but those (`onfocus=clear()`, `style=a:b;`). Each quoted value
# is bounded, so one stray quote cannot run a match across the document; a tag
# with a stray quote, or a quoted value over 2,048 characters, is not read.
# An unquoted "anything but `>`" run made a series of unclosed tags quadratic
# (cubic with two runs in one tag); a test pins its absence.
_TAG_UNIT = r"""(?:=\s*\\?"[^"]{0,2048}"|=\s*\\?'[^']{0,2048}'|[^<>"'])"""
_TAG_RUN = _TAG_UNIT + "*"


def _tag_run_to(anchor: str) -> str:
    """A tag run that stops at the first ``anchor`` and cannot pass it.

    A regex with two runs around an anchor (`<input RUN type=password RUN
    value=`) otherwise retries the second run from every copy of the anchor
    in one unclosed tag: quadratic (56 KB took five seconds). Stopping at the
    first copy tries it once. Python 3.10 has no atomic groups, and a capture
    group would renumber the groups every caller reads.
    """
    return r"(?:(?!" + anchor + r")" + _TAG_UNIT + r")*"


# An attribute value as its own group. Quoted, it runs to the quote that
# opened it (a JS-escaped `\"` included), so `value="ab'cd"` is one value —
# but it does not start with the other quote: `value="' + $("#pw").val()` is
# script building the markup, not a value; a
# backslash run belongs to it only before an ordinary character, so the run
# that escapes the closing quote stays outside. Unquoted, it stops at
# whitespace or the tag's `>`, so the markup after the tag survives.
_ATTR_VALUE = (
    r"""((?<=")(?!')(?:[^"\\]|\\+(?=[^"\\]))+|(?<=')(?!")(?:[^'\\]|\\+(?=[^'\\]))+|(?<!["'\\])[^\s"'\\>]+)"""
)


# Sibling-element label/value pairs where the value occupies its OWN element.
# Technicolor .jst (XB6/XB7/XB8/XB10 family) renders the "Device Label
# Information" sticker block on network_setup.jst as:
#
#     <span class="readonlyLabel">Default Password:</span>
#     <span class="value">orange4213table</span>
#
# Passes 2 and 2d reach their values with a bare tag chain (`<` _TAG_RUN `>`),
# but a bare chain is too loose for credential labels: its `\s*` also runs
# through ordinary prose, so gateway help text such as
#
#     $.i18n("<strong>Password:</strong> Enter the Password you registered")
#
# matches the word "Enter". The discriminator is structural, not lexical —
# help-text prose shares a text node with its label element, while a sticker
# value opens its own element and is that element's entire text content.
#
# The value may not contain whitespace. Every sticker value across the
# committed fleet is a single token, while every hint, status, and prose
# false positive is not:
#
#     <label>Password:</label><div class="hint">Must be at least 8 characters</div>
#     <dt>Password:</dt><dd>Not set</dd>
#
# Requiring the element's entire text to be one whitespace-free token rejects
# those without needing to know what the words mean. The cost is a genuine
# limitation: an SSID containing a space is not matched by these rules. That is
# the deliberate side of the ADR-12 trade — a space-containing element text
# cannot be told apart from prose structurally, and over-redacting gateway UI
# copy is the worse failure.
#
# The optional `\([^)]{0,24}\)` group carries the parenthetical qualifier
# Technicolor puts between label and colon ("Default Network Name (SSID):").
#
# Exported (not underscore-private) because `validation/secrets.py` imports
# these: the sanitizer and the validator must not diverge on what counts as a
# labeled default credential. See ADR-14.
def _sibling_label_value_pattern(labels: str, separators: str = ":") -> re.Pattern[str]:
    """Build a pattern matching `<tag>LABEL:</tag><tag>VALUE</tag>` pairs.

    Args:
        labels: Regex alternation of label texts (already escaped/grouped).
        separators: Accepted label/value separator characters. Each is escaped
            individually — interpolating them raw would let a future addition
            silently form a range (``":-="`` becoming ``[:-=]``, which matches
            ``;`` and ``<``).

    Returns:
        Compiled pattern with group 1 = label through the value element's
        opening tag (re-emitted verbatim so markup is preserved) and group 2 =
        the value itself.
    """
    separator_class = "[" + "".join(re.escape(c) for c in separators) + "]"
    return re.compile(
        r"((?:" + labels + r")\s*(?:\([^)]{0,24}\))?\s*" + separator_class + r"\s*"
        r"</[a-zA-Z]" + _TAG_RUN + r">\s*"  # label element closes
        r"<[a-zA-Z]" + _TAG_RUN + r">\s*)"  # value element opens
        r"([^<>\s]+)"  # value: the element's entire text, one token
        r"(?=\s*</)",  # value element closes
        re.IGNORECASE,
    )


# Label vocabulary mirrors pass 7 minus bare `key`, which is a false-positive
# magnet once the match may cross element boundaries (`metaKey`, `monkey`).
SIBLING_PASSWORD_RE = _sibling_label_value_pattern(r"password|passphrase|psk|wpa[0-9]*\s*key")

# SSID vocabulary extends pass 7a with the connection-status heading form,
# which separates label from value with a hyphen rather than a colon:
#     <span id="priwifinet">Private Wi-Fi Network- </span>
#     <span class="connection_text">Andrew</span>
# That heading renders the *live* SSID, not the sticker default — the xb6
# capture carries a household member's given name there.
SIBLING_SSID_RE = _sibling_label_value_pattern(r"ssid|network\s*name|wi-?fi\s*network", separators=":-")

# Attribute-anchored SSID values: the element naming itself an SSID holder via
# class/id carries the network name as its text, with no adjacent label at all.
#     <td headers="private-Name"><b><font class="wifi_ntwrk">XFSETUP-9210</font></b></td>
#
# The attribute must name a *value* holder. Classes like `ssid_help`,
# `ssid-label`, `ssidTitle`, and `ssid_desc` decorate copy about the SSID rather
# than holding one, and matching `ssid` as a bare substring redacted their text
# ("Choose a name for your network"). Helper suffixes are therefore excluded,
# and `<th>` stays excluded because a column heading is not a value
# ("Source SSID Index").
_SSID_ATTRIBUTE_HELPER_SUFFIX = r"(?:help|label|desc|descr|description|title|tip|hint|note|msg|message|text|error|caption|legend|head|header)"
_SSID_ATTRIBUTE = (
    r"\b(?:class|id)\s*=\s*\\*[\"'][^\"'<>\\]*"
    r"(?:ssid|wifi_ntwrk|wifi[-_]?network|priwifinet|wireless[-_]?name)"
    r"(?![-_]?" + _SSID_ATTRIBUTE_HELPER_SUFFIX + r")"
    r"[^\"'<>\\]*\\*[\"']"
)
SSID_ATTRIBUTE_RE = re.compile(
    r"(<(?!th[\s>])[a-zA-Z][\w-]*" + _tag_run_to(_SSID_ATTRIBUTE) + _SSID_ATTRIBUTE + _TAG_RUN + r">\s*)"
    r"([^<>\s]+)"  # value: the element's entire text, one token
    r"(?=\s*</)",
    re.IGNORECASE,
)

# SSID values listed as the options of an SSID-named <select>. The network name
# has no label and no attribute of its own here — only the enclosing control
# identifies it:
#     <select name="mac_ssid" id="mac_ssid"><option value="17">XFSETUP-9210</option></select>
_SSID_SELECT_ATTRIBUTE = r"\b(?:name|id|class)\s*=\s*\\*[\"'][^\"'<>\\]*ssid[^\"'<>\\]*\\*[\"']"
SSID_SELECT_RE = re.compile(
    r"<select\b" + _tag_run_to(_SSID_SELECT_ATTRIBUTE) + _SSID_SELECT_ATTRIBUTE + _TAG_RUN + r">"
    r"(?:(?!<select\b).)*?</select>",
    re.IGNORECASE | re.DOTALL,
)
# Group 1 is the opening tag, group 2 the option text. An option whose `value`
# attribute is empty is a chooser placeholder ("-- Select --"), never a network.
SSID_OPTION_RE = re.compile(
    r"(<option\b(?!"
    + _TAG_RUN
    + r"\bvalue\s*=\s*\\*[\"']\s*\\*[\"'])"
    + _TAG_RUN
    + r">\s*)([^<>\s]+)(?=\s*</option>)",
    re.IGNORECASE,
)


# Labeled serials: pass 2 (label then value, inline, in a sibling element, or
# in the next table cell — `</td><td>` is one more hop of the tag chain).
# Defined once and imported by
# `validation/secrets.py`; `pii.json`'s serial_number regex carries
# SERIAL_LABEL_RE verbatim (a test pins the two). So the sanitizer, `validate`
# and `check_for_pii` share one label vocabulary and one value rule, and
# `validate` never reports a labeled serial no sanitize run removes.
#
# The tag chain (`<` _TAG_RUN `>`, repeated) tolerates whitespace between tags, so
# sibling-element pairs match (Technicolor .jst renders
# <span>Serial Number:</span>\n<span class="value">\nVALUE</span>), and the
# label's own closing tags may precede its separator (<b>Serial Number</b>:).
# The value must carry a digit, as every real serial does: without it the
# passes redacted words in label position ("SN Status", "Serial Number:
# Disabled"). An email's local part is not a serial (the email pass's
# `user_<hash>@redacted.invalid` would otherwise read as one), but only a
# whole email is excluded: a serial followed by `@host` (`4131N12345678@cm1`)
# is still a serial. The chain hops only tags, so a following row's label
# text stops it: a row whose serial is a template placeholder never lends the
# next row's value. A bare `Serial` or `Serial ID` label counts only with a
# separator after it (`Serial:`), so prose naming a serial port or number is
# not a label.
#
# A label can also be an i18n key on an empty label element whose text the
# page's script fills in from a language file (Technicolor CGA2121
# `<th scope="row" data-i18n="atg_serial_number"></th><td>VALUE</td>`): a
# `data-i18n` key ending in `serial` or `serial_number` (`serialnum`,
# `serial-no`). That label runs through the label element's close and the
# value element's opening tags and must be followed by the value itself, so
# an empty value cell never lends the next row's.
_SERIAL_LABELS = r"Serial\s*Number|SerialNum|Serial\s*No|Serial(?:\s*ID)?(?=\s*(?:</\w+>\s*)*[.:=])|SNo?|S/N"
_SERIAL_I18N_LABEL = (
    r"data-i18n=\\*[\"'][\w.-]*?serial(?:[_-]?(?:number|num|no))?\\*[\"'][^<>]*>"
    r"\s*</\w+>\s*(?:<[A-Za-z][^<>]*>\s*)+(?=[a-zA-Z0-9\-_]*\d)"
)
_SERIAL_VALUE = r"(?=[a-zA-Z0-9\-_]*\d)(?!" + EMAIL_LOCAL_PART + "@" + EMAIL_DOMAIN + r")[a-zA-Z0-9\-_]{5,}"
SERIAL_LABEL_RE = re.compile(
    r"(\b(?:"
    + _SERIAL_LABELS
    + r")\b|"
    + _SERIAL_I18N_LABEL
    + r")(\s*(?:</\w+>\s*)*[.:\s=]*(?:<"
    + _TAG_RUN
    + r">\s*)*)("
    + _SERIAL_VALUE
    + r")",
    re.IGNORECASE,
)
# Every SERIAL_LABEL_RE label holds one of these; a text without one cannot
# match, so the costlier pattern is skipped.
SERIAL_LABEL_HINT_RE = re.compile(r"s/?n|serial", re.IGNORECASE)

# Account/subscriber IDs: pass 3. Group 1 runs from the label through its
# separator, any tags opening the value's element (`Account ID: <b>`) and an
# opening quote, kept as written; group 2 is the value, which stops at a tag,
# a quote, `&` or `;`, so the markup, script or query around it survives. `pii.json`'s account_id regex carries it verbatim (a test pins the
# two), so check_for_pii reports what this pass replaces.
ACCOUNT_LABEL_RE = re.compile(
    r"((?:Account|Subscriber|Customer|Device)\s*(?:ID|Number)\s*[:\s=]+(?:<" + _TAG_RUN + r">\s*)*[\"']?)"
    r"([^\s<>\"'&;]+)",
    re.IGNORECASE,
)

# WPS PINs (pass 2d), password inputs (pass 8) and CSRF meta tags (pass 10).
# `pii.json` carries each verbatim (a test pins them), so check_for_pii reports
# what these passes replace. An attribute's quote may be JS-escaped, at any
# depth (`\"`, `\\\"`: a `document.write` string, itself in a JSON body); a
# password input's or CSRF token's value group is _ATTR_VALUE, and group 3 is
# its closing quote.
_QUOTE = r"(?:\\*[\"'])?"
WPS_PIN_LABEL_RE = re.compile(
    r"(WPS[\s_-]*PIN|PIN[\s_-]*Code|Pairing[\s_-]*PIN|Default[\s_-]*PIN)\b(\s*[:\s=]*(?:<"
    + _TAG_RUN
    + r">\s*)*)(\d{8})\b",
    re.IGNORECASE,
)
_PASSWORD_TYPE = rf"type={_QUOTE}password"
_CSRF_NAME = rf"name={_QUOTE}csrf-token"
PASSWORD_INPUT_RE = re.compile(
    rf"(<input{_tag_run_to(_PASSWORD_TYPE)}{_PASSWORD_TYPE}{_QUOTE}{_TAG_RUN}value={_QUOTE}){_ATTR_VALUE}({_QUOTE})",
    re.IGNORECASE,
)
CSRF_META_RE = re.compile(
    rf"(<meta{_tag_run_to(_CSRF_NAME)}{_CSRF_NAME}{_QUOTE}{_TAG_RUN}content={_QUOTE}){_ATTR_VALUE}({_QUOTE})",
    re.IGNORECASE,
)

# Labeled passwords (pass 7) and session tokens (pass 9): group 1 is the
# label, group 2 the separator and any opening quote (kept as written), group 3
# the value. The value stops at a quote however deeply it is escaped, so in
# `password=\"hunter2x\"` it is `hunter2x`, not a lone backslash with the
# secret left after it. A backslash run belongs to the value only when an
# ordinary character follows it, so a run before the closing quote stays in
# place and the string around the value still closes. `pii.json` carries both
# verbatim.
_LABELED_VALUE_CHAR = r"""(?:[^"'<>\s\\]|\\+(?=[^"'<>\s\\]))"""
# Group 2 is the separator — spacing entities included (`Password:&nbsp;x`), so
# `Password:&nbsp;&nbsp;</td>` has no value to take — then an opening quote, or
# for an unquoted value a check that it is not code: a negation (`!0`), an
# entity, or a call (`c.getPasswordField(`, `function(e,t,n)`). Minified
# script supplies those after `password:` and `cookie=` (181 fleet matches,
# none a credential); a quoted value is data and is always taken.
_SPACING_ENTITY = r"&(?:nbsp|ensp|emsp|thinsp|#160|#x[aA]0);"
_LABELED_SEPARATOR = (
    r"(\s*[=:]\s*(?:" + _SPACING_ENTITY + r"\s*)*(?:\\*[\"']|(?![!&]|[A-Za-z_$][\w$]*(?:\.[\w$]+)*\()))"
)
# `key` counts as a credential label only glued to a word (`wifikey`,
# `wifi0_wpapsk_key`, `passkey`). A bare `key` is a script variable as often
# as a label (all 44 unredacted fleet matches are JavaScript assignments), so
# its value is offered for review instead (KEY_FIELD_RE).
PASSWORD_FIELD_RE = re.compile(
    r"(password|passphrase|psk|wpa[0-9]*key|(?<=[A-Za-z0-9_])key)"
    + _LABELED_SEPARATOR
    + r"("
    + _LABELED_VALUE_CHAR
    + r"+)",
    re.IGNORECASE,
)
KEY_FIELD_RE = re.compile(
    r"(?<![A-Za-z0-9_$])(key)" + _LABELED_SEPARATOR + r"(" + _LABELED_VALUE_CHAR + r"+)",
    re.IGNORECASE,
)
# A session token is a value of at least this many characters.
SESSION_TOKEN_MIN_LENGTH = 20
SESSION_TOKEN_RE = re.compile(
    r"(session|token|auth|cookie)"
    + _LABELED_SEPARATOR
    + r"("
    + _LABELED_VALUE_CHAR
    + rf"{{{SESSION_TOKEN_MIN_LENGTH},}})",
    re.IGNORECASE,
)

# A labeled value's position decides what it is (`labeled_literal`). In script
# code — inside a `<script>` element, outside its strings, comments and regex
# literals — an unquoted value is JavaScript: `password = password;`,
# `password: password.value`, `password: {`, `currentpassword == 0`. Only a
# number there is a literal. Anywhere else (markup text, an attribute, a JS
# string's contents, a URL) a bare token is a literal, as a quoted value is:
# the value after a quote sits inside the string the quote opens.
#
# A script body runs to the first `</script`, as a browser reads it. Anything
# the scanner cannot be sure is script stays data, so a misread redacts rather
# than keeps: a `<script` tag whose attribute run is broken, one with no
# `</script` after it, one whose `type` is not JavaScript (`text/x-tmpl` and
# `text/template` bodies are markup templates), and one inside an HTML
# comment. A body with no markup that opens as JavaScript (`//`, `/*`, `var`,
# `let`, `const`, `function`, `(function`, `!function`) is one script: a
# firmware serving its `.js` files as `text/html` routes them here.
_SCRIPT_OPEN_RE = re.compile(rf"<!--|<script\b({_TAG_RUN})>", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script", re.IGNORECASE)
_NON_JS_TYPE_RE = re.compile(
    r"""\btype\s*=\s*\\?["']?\s*(?!(?:(?:text|application)/(?:x-)?(?:java|ecma|j)script|module)\b)[^\s"'\\>]""",
    re.IGNORECASE,
)
_JS_BODY_RE = re.compile(r"[\ufeff\s]*(?=//|/\*|(?:var|let|const|function)\b|[(!]\s*function\b)")
_JS_TOKEN_RE = re.compile(
    r"""(?P<space>\s+)|(?P<quote>['"`])|(?P<line_comment>//|<!--)|(?P<block_comment>/\*)|(?P<slash>/)"""
    r"""|(?P<html_close>-->)"""
    r"""|(?P<word>[A-Za-z_$][\w$]*)|(?P<number>\d[\w.]*)|(?P<close>[)\]])|(?P<punct>[\s\S])"""
)
# A quoted string stops at its closing quote or, unterminated, at the line end
# (a template literal spans lines); an unterminated string is data to the line
# end, so a misread never turns string contents into code.
_JS_STRING_RE = {
    "'": re.compile(r"'(?:[^'\\\n]|\\[\s\S])*'?"),
    '"': re.compile(r'"(?:[^"\\\n]|\\[\s\S])*"?'),
    "`": re.compile(r"`(?:[^`\\]|\\[\s\S])*`?"),
}
_JS_REGEX_LITERAL_RE = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[A-Za-z]*")
# After one of these words a `/` opens a regex literal; after any other word,
# a number or a closing bracket it divides.
_JS_OPERATOR_WORDS = frozenset(
    {
        "return",
        "typeof",
        "case",
        "do",
        "else",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "instanceof",
        "yield",
    }
)
_CODE_LITERAL_RE = re.compile(r"\d[\w.]*")


def _script_body_code_spans(html: str, start: int, end: int, spans: list[tuple[int, int]]) -> None:
    """Append the code spans of the script body ``html[start:end]`` to ``spans``."""
    pos = code_start = start
    divides = False  # whether a `/` here divides rather than opening a regex
    while pos < end:
        # The last alternative matches any character, so a token always matches.
        token = cast("re.Match[str]", _JS_TOKEN_RE.match(html, pos, end))
        kind = token.lastgroup
        skip_to = None
        if kind == "quote":
            skip_to = cast("re.Match[str]", _JS_STRING_RE[token.group()].match(html, pos, end)).end()
            divides = True
        elif kind == "line_comment":
            newline = html.find("\n", pos, end)
            skip_to = end if newline < 0 else newline
        elif kind == "html_close" and not html[html.rfind("\n", start, pos) + 1 : pos].strip():
            # `-->` opening a line is a comment, as `<!--` is anywhere.
            newline = html.find("\n", pos, end)
            skip_to = end if newline < 0 else newline
        elif kind == "block_comment":
            close = html.find("*/", pos + 2, end)
            skip_to = end if close < 0 else close + 2
        elif kind == "slash" and not divides:
            regex_literal = _JS_REGEX_LITERAL_RE.match(html, pos, end)
            if regex_literal is not None:
                skip_to = regex_literal.end()
                divides = True
        elif kind == "word":
            divides = token.group() not in _JS_OPERATOR_WORDS
        elif kind in ("number", "close"):
            divides = True
        elif kind != "space":
            divides = False
        if skip_to is None:
            pos = token.end()
            continue
        if pos > code_start:
            spans.append((code_start, pos))
        pos = code_start = skip_to
    if end > code_start:
        spans.append((code_start, end))


def script_code_spans(html: str) -> list[tuple[int, int]]:
    """Return the sorted ``(start, end)`` offsets of script code in ``html``.

    Script code is a JavaScript ``<script>`` element's body, or a whole body
    that opens as JavaScript, less its strings, comments and regex literals.
    """
    spans: list[tuple[int, int]] = []
    if (javascript := _JS_BODY_RE.match(html)) is not None:
        _script_body_code_spans(html, javascript.end(), len(html), spans)
        return spans
    pos = 0
    while (opening := _SCRIPT_OPEN_RE.search(html, pos)) is not None:
        if opening.group(1) is None:  # an HTML comment
            close = html.find("-->", opening.end())
            if close < 0:
                break
            pos = close + 3
            continue
        closing = _SCRIPT_CLOSE_RE.search(html, opening.end())
        if closing is None:
            break
        if _NON_JS_TYPE_RE.search(opening.group(1)) is None:
            _script_body_code_spans(html, opening.end(), closing.start(), spans)
        pos = closing.start()
    return spans


_BRACE_RE = re.compile(r"[{}]")


class ScriptCode:
    """Answers whether an offset of one text is script code, scanning the text on first use."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: list[int] | None = None
        self._ends: list[int] = []

    def _scan(self) -> list[int]:
        if self._starts is None:
            spans = script_code_spans(self._text)
            self._starts = [start for start, _ in spans]
            self._ends = [end for _, end in spans]
        return self._starts

    def contains(self, offset: int) -> bool:
        """Whether ``offset`` lies in script code."""
        starts = self._scan()
        index = bisect.bisect_right(starts, offset) - 1
        return index >= 0 and offset < self._ends[index]

    def block_end(self, open_brace: int) -> int:
        """The offset after the ``}`` closing the block ``open_brace`` opens, or the text's end.

        Only braces in script code count: one in a string, comment or regex
        literal opens and closes nothing.
        """
        starts = self._scan()
        depth = 0
        for index in range(max(bisect.bisect_right(starts, open_brace) - 1, 0), len(starts)):
            for brace in _BRACE_RE.finditer(self._text, max(starts[index], open_brace), self._ends[index]):
                depth += 1 if brace.group() == "{" else -1
                if depth == 0:
                    return brace.end()
        return len(self._text)


def labeled_literal(match: re.Match[str], code: ScriptCode, min_length: int = 1) -> str | None:
    """Return the literal a labeled-value match (group 3) replaces, or ``None`` when it is code.

    Outside script code the whole value is the literal. In script code only a
    number is (`password = 12345678;` replaces `12345678`, so the `;` stays);
    an identifier, member, object or operator is JavaScript and is kept.
    ``min_length`` is the pattern's own value length (``SESSION_TOKEN_MIN_LENGTH``).
    """
    value = match.group(3)
    if not code.contains(match.start(3)):
        return value
    number = _CODE_LITERAL_RE.match(value)
    if number is None or len(number.group()) < min_length:
        return None
    return number.group()


# Of the patterns with a pass of their own (DEDICATED_PASS_PATTERNS), the ones
# whose pass only the HTML engine runs. On a JSON or text
# route their regexes match source code (`key:!0`, `auth = sign(...)`) far more
# than values, so check_for_pii reports them only in content the sanitizer
# routes to the HTML engine.
HTML_ONLY_PATTERNS = frozenset(
    {
        "wps_pin",
        "account_id",
        "password_field",
        "password_input",
        "session_token",
        "csrf_token",
        "config_path",
    }
)


def pattern_file_patterns(
    custom_patterns: str | dict[str, Any] | None = None,
) -> list[tuple[str, re.Pattern[str], str]]:
    """The pattern file's patterns pass 0 applies, as ``(name, regex, prefix)``.

    Every pattern without a pass of its own (``DEDICATED_PASS_PATTERNS``) —
    the number patterns and any custom one — compiled by ``compile_pattern``;
    a domain's include_patterns holds. Resolve once per call and pass the
    list to ``redact_pattern_file_matches`` for each text.
    """
    return [
        (name, regex, definition.get("replacement_prefix", "CUSTOM"))
        for name, regex, definition in _compiled_pii_patterns(load_pii_patterns(custom_patterns))
        if name not in DEDICATED_PASS_PATTERNS
    ]


def redact_pattern_file_matches(
    text: str,
    hasher: Hasher,
    collector: RedactionCollector,
    patterns: Sequence[tuple[str, re.Pattern[str], str]],
) -> str:
    """Apply the pattern file's patterns that have no pass of their own (pass 0).

    Every route runs it — the HTML engine first of all its passes, and the
    JSON and text routes on each text they sanitize — so a custom pattern
    matches anywhere in content. A match is hashed with its pattern's
    prefix, except the built-in number patterns, which keep one rule on every
    route: a card-shaped number (``credit_card_*``) only when it passes the
    Luhn check, and an SSN-shaped one is offered for review, never hashed.

    Args:
        text: Text to sanitize
        hasher: Hasher for placeholder generation
        collector: Collector for redaction counts and review flags
        patterns: ``pattern_file_patterns()`` for the call's custom patterns

    Returns:
        The text with pattern matches replaced
    """
    for name, regex, prefix in patterns:
        text = regex.sub(_pattern_file_replacer(name, regex, prefix, hasher, collector), text)
    return text


# Named groups that make a pattern replace part of its match with a
# format-preserving placeholder instead of `PREFIX_<hash>` over the whole match.
MAC_GROUP = "mac"
IP_HEX_GROUP = "ip_hex"


def hex_placeholder(kind: str, digits: str, hasher: Hasher) -> str:
    """Placeholder for hex digits that spell a MAC or an IPv4 address, same length and case style.

    ``mac``: 12 digits → ``hash_mac``'s digits (locally administered), or
    ``X`` x 12 without a salt. ``ip_hex``: 8 digits spelling a private IPv4
    address → the hex of the address ``hash_ip`` writes for it (``10.255.x.y``),
    or ``00000000`` (``0.0.0.0``) without a salt. A group that does not spell
    one comes back as ``X`` x len, so nothing real survives a malformed match.
    """
    upper = digits.upper() == digits and digits.lower() != digits
    if kind == MAC_GROUP:
        placeholder = (
            "X" * len(digits) if hasher.salt is None or len(digits) != 12 else hasher.hash_mac(digits)
        )
    elif len(digits) != 8:
        placeholder = "X" * len(digits)
    elif hasher.salt is None:
        placeholder = "0" * 8
    else:
        address = ".".join(str(int(digits[i : i + 2], 16)) for i in range(0, 8, 2))
        placeholder = "".join(
            f"{int(part):02x}" for part in hasher.hash_ip(address, is_private=True).split(".")
        )
    return placeholder.upper() if upper else placeholder


def _pattern_file_replacer(
    name: str, regex: re.Pattern[str], prefix: str, hasher: Hasher, collector: RedactionCollector
) -> Callable[[re.Match[str]], str]:
    kind = (
        MAC_GROUP
        if MAC_GROUP in regex.groupindex
        else IP_HEX_GROUP
        if IP_HEX_GROUP in regex.groupindex
        else None
    )

    def replace(match: re.Match[str]) -> str:
        if kind is not None and match.group(kind) is not None:
            collector.record_auto_redaction(name)
            start, end = match.span(kind)
            offset = match.start()
            whole = match.group(0)
            return (
                whole[: start - offset]
                + hex_placeholder(kind, match.group(kind), hasher)
                + whole[end - offset :]
            )
        value = match.group(0)
        if name.startswith("credit_card_") and not luhn_valid(value):
            return value
        if name == "ssn":
            collector.flag_value(
                value,
                "ssn",
                ConfidenceLevel.MEDIUM,
                match.string[max(0, match.start() - 20) : match.end() + 20],
                "Possible SSN pattern (###-##-####)",
            )
            return value
        collector.record_auto_redaction(name)
        return hasher.hash_generic(value, prefix)

    return replace


def is_structural_value_sensitive(value: str, custom_patterns: str | dict[str, Any] | None = None) -> bool:
    r"""Check whether a structurally-located element value should be redacted.

    The patterns above locate a value by markup position; this decides whether
    the located text is actually a credential or network name. Shared by the
    sanitizer, ``validate``, and ``check_for_pii`` so a value one of them
    redacts is never reported as a leak by another.

    Rejects, in order: labels (text ending in a separator, as in
    ``<span id="priwifinet">Private Wi-Fi Network-</span>``), values already
    redacted, bare integers (row indices — mirroring the universal ``^\\d+$``
    entry in ``SAFE_PATTERNS``), and known-safe status words (``Enabled``,
    ``Disabled``, ``N/A``) that appear in the same element position as a value.

    Args:
        value: The element's text content
        custom_patterns: Optional path to custom patterns file

    Returns:
        True if the value should be treated as sensitive
    """
    from har_capture.sanitization.heuristics import is_safe_value

    if not value or value.endswith((":", "-")):
        return False
    if _OPTION_INDEX_RE.match(value):
        return False
    if is_redacted(value, custom_patterns):
        return False
    return not is_safe_value(value)


# Bare integers are row indices, not network names. This mirrors the universal
# `^\d+$` entry in heuristics.SAFE_PATTERNS.
_OPTION_INDEX_RE = re.compile(r"^\d+$")


def iter_ssid_option_values(
    content: str, custom_patterns: str | dict[str, Any] | None = None
) -> Iterator[tuple[str, int]]:
    """Yield ``(value, offset)`` for sensitive options inside SSID-named selects.

    Shared by the sanitizer, ``validate``, and ``check_for_pii`` so all three
    agree on which option values are network names.

    Args:
        content: HTML content to scan.
        custom_patterns: Optional path to custom patterns file.

    Yields:
        The option's text and its offset **within ``content``**. The offset is
        rebased onto the document — ``SSID_OPTION_RE`` runs against the matched
        ``<select>`` substring, so its own offsets are relative to that element
        and would report the wrong line number.
    """
    for select_match in SSID_SELECT_RE.finditer(content):
        base = select_match.start()
        for option_match in SSID_OPTION_RE.finditer(select_match.group(0)):
            value = option_match.group(2)
            if is_structural_value_sensitive(value, custom_patterns):
                yield value, base + option_match.start(2)


# The review category a redacted network name or passphrase is registered
# under: a copy of it that no rule matched elsewhere in the capture is flagged
# with that category, whose placeholder prefix is the one written here.
REVIEW_CATEGORY_BY_PREFIX = {"WIFI": "wifi_ssid", "PASS": "password"}  # pragma: allowlist secret


def _network_name_placeholder(value: str, hasher: Hasher, collector: RedactionCollector) -> str:
    """The ``WIFI_`` placeholder for a network name, registered so a surviving copy is flagged."""
    placeholder = hasher.hash_generic(value, "WIFI")
    collector.record_redacted_value(value, placeholder, review_as=REVIEW_CATEGORY_BY_PREFIX["WIFI"])
    return placeholder


def capture_pipe_context(values: list[str], index: int, window: int = 3) -> str:
    """The review context for one pipe-delimited value: its neighbours, the value marked ``>>>value<<<``.

    Args:
        values: Every value of the pipe-delimited string
        index: Position of the flagged value
        window: Neighbours to keep on each side

    Returns:
        The values within ``window`` of ``index``, joined by ``|``
    """
    start = max(0, index - window)
    end = min(len(values), index + window + 1)
    return "|".join(f">>>{values[i]}<<<" if i == index else values[i] for i in range(start, end))


def _is_redacted_pipe_value(value: str) -> bool:
    """Whether a pipe-delimited value is a placeholder: ``***…``, ``PREFIX_<hash>`` or the static MAC.

    A cell holding several values between tags (Netgear's
    ``10.255.0.5<br>2001:db8::1``) is a placeholder when every part is one.
    """
    if (
        value.startswith("***")
        or _ALREADY_REDACTED_HASH_RE.match(value) is not None
        or value == "XX:XX:XX:XX:XX:XX"
    ):
        return True
    parts = [part.strip() for part in _TAG_RE.split(value) if part.strip()] if _TAG_RE.search(value) else []
    return bool(parts) and all(is_redacted(part) for part in parts)


def _sanitize_pipe_value(
    value: str,
    *,
    hasher: Hasher,
    collector: RedactionCollector,
    safe_values: set[str],
    extra_safe_patterns: list[re.Pattern[str]],
    compiled_detectors: list[Any],
    heuristics: HeuristicMode,
    values_context: list[str],
    value_index: int,
    all_values: list[str] | None = None,
    commented: bool = False,
) -> str:
    """Process a single pipe-delimited value.

    Returns the sanitized value (hashed), the original value (preserved),
    or the original value with a side-effect flag recorded in the collector.

    Args:
        value: Raw value from pipe-delimited string (stripped)
        hasher: Hasher for correlation-preserving redaction
        collector: Collector for recording redactions and flags
        safe_values: Case-insensitive safe value set from tagValueList config
        extra_safe_patterns: Domain-specific safe value regex patterns
        compiled_detectors: Domain heuristic detectors
        heuristics: Heuristic mode (DISABLED, FLAG, REDACT)
        values_context: Already-processed values (for adjacency detection)
        value_index: Position in the pipe-delimited string
        all_values: Full original value list (for FLAG mode context capture)
        commented: The blob sits in commented-out script (marks the flag)

    Returns:
        Sanitized or preserved value string
    """
    from har_capture.sanitization.heuristics import (
        analyze_value,
        is_safe_value,
    )

    val_lower = value.lower()

    # Skip empty values, safe values, and already-redacted placeholders
    if not value or is_safe_value(value, extra_safe_patterns):
        return value

    # Skip already-redacted values (e.g., MAC_xxxxx, MODEM_SN_xxxxx)
    if _is_redacted_pipe_value(value):
        return value

    # Check if value is in safe list
    if val_lower in safe_values:
        return value

    # AUTO-REDACT: Known reliable patterns
    # MAC addresses
    if MAC_RE.fullmatch(value):
        if is_constant_mac(value):
            return value
        collector.record_auto_redaction("mac_address")
        return hasher.hash_mac(value)

    # Serial numbers with SN/S/N prefix
    if _PIPE_SERIAL_RE.match(value):
        collector.record_auto_redaction("serial_number")
        return hasher.hash_generic(value, "SERIAL")

    # HEURISTICS: Analyze unknown values (opt-in)
    if heuristics != HeuristicMode.DISABLED:
        should_flag, confidence, category, reason = analyze_value(
            value,
            values_context=values_context,
            value_index=value_index,
            extra_safe_patterns=extra_safe_patterns,
            compiled_detectors=compiled_detectors,
        )

        if should_flag:
            if heuristics == HeuristicMode.REDACT:
                collector.record_auto_redaction(category)
                return hasher.hash_sensitive_value(value, category)
            if heuristics == HeuristicMode.FLAG:
                context = capture_pipe_context(all_values or [], value_index)
                collector.flag_value(value, category, confidence, context, reason, commented=commented)

    # Preserve value (either not flagged, or flagged for review)
    return value


def redact_labeled_serials(
    text: str,
    hasher: Hasher,
    collector: RedactionCollector,
    custom_patterns: str | dict[str, Any] | None = None,
) -> str:
    """Redact serials a label names — HTML engine pass 2, for every body.

    ``SERIAL_LABEL_RE``: ``Serial Number: VALUE``, the label closed by tags
    before its separator, the value in a sibling element or the next table
    cell. The label, separator and tag run are re-emitted verbatim, so only the
    value is replaced. The value class holds no quote or backslash, so the
    pass is safe on raw JSON text as well as markup and script — the text
    ``validate`` scans with the same patterns.

    Args:
        text: Body text (markup, JSON or plain text)
        hasher: Hasher for the ``SERIAL_<hash>`` placeholder
        collector: Collector to record redactions
        custom_patterns: Optional custom patterns for the allowlist check

    Returns:
        The text with labeled serial values replaced
    """

    def replace_serial(match: re.Match[str]) -> str:
        if is_redacted(match.group(3), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("serial_number")
        placeholder = hasher.hash_generic(match.group(3), "SERIAL")
        collector.record_redacted_value(match.group(3), placeholder, serial=True)
        return f"{match.group(1)}{match.group(2)}{placeholder}"

    return SERIAL_LABEL_RE.sub(replace_serial, text)


def redact_vendor_serials(
    content: str,
    compiled_detectors: list[Any],
    hasher: Hasher,
    collector: RedactionCollector,
) -> str:
    """Auto-redact vendor-format serials appearing as standalone tokens.

    Applies the high-confidence ``serial_number`` detectors (known vendor
    serial layouts, e.g. Netgear's 13-char format) to delimiter-bounded
    candidate tokens anywhere in ``content``. This is what catches a serial
    inside a pipe-delimited blob (tagValueList) or a bare JS assignment,
    where no label exists for the labeled serial passes to anchor on.

    ``har-capture validate`` applies the same detectors to the same token
    extraction (``validation/secrets.py``) — the two tools must agree on
    what counts as a vendor serial.

    Args:
        content: Text to scan (HTML, JS, or other text content)
        compiled_detectors: Full detector list; filtered internally
        hasher: Hasher for correlation-preserving redaction
        collector: Collector recording each redaction

    Returns:
        Content with vendor-format serial tokens replaced by SERIAL_ hashes
    """
    from har_capture.patterns.loader import (
        VENDOR_SERIAL_TOKEN_RE,
        high_confidence_serial_detectors,
        match_vendor_serial,
    )

    serial_detectors = high_confidence_serial_detectors(compiled_detectors)
    if not serial_detectors:
        return content

    def replace_serial_token(match: re.Match[str]) -> str:
        token = match.group(0)
        if is_stand_in(token) or match_vendor_serial(token, serial_detectors) is None:
            return token
        collector.record_auto_redaction("serial_number")
        placeholder = hasher.hash_generic(token, "SERIAL")
        collector.record_redacted_value(token, placeholder, serial=True)
        return placeholder

    return VENDOR_SERIAL_TOKEN_RE.sub(replace_serial_token, content)


def is_private_ip_in_range(ip: str) -> bool:
    """Check a ``PRIVATE_IP_RE`` match names an address: every octet 255 or less.

    The private ranges' first octets (10, 172, 192) are never version
    strings, so ``is_valid_ip_address``'s heuristic does not apply; and a
    zero-padded octet (``192.168.001.100``, which ``ipaddress`` rejects) is
    still an address as devices print it. ``192.168.1.999`` is not.

    Args:
        ip: Dotted quad matched by ``PRIVATE_IP_RE``

    Returns:
        True if every octet is in range
    """
    return all(int(octet) <= 255 for octet in ip.split("."))


def is_valid_ip_address(value: str) -> bool:
    """Check if dotted-decimal string is a valid IPv4 address (not a version string).

    Validates both structure and heuristics to avoid false positives on version strings.

    Args:
        value: Dotted-decimal string (e.g., "192.168.1.1" or "5.7.1.5")

    Returns:
        True if valid IP address, False if likely version string or invalid

    Examples:
        >>> is_valid_ip_address("192.168.1.1")
        True
        >>> is_valid_ip_address("10.0.0.1")
        True
        >>> is_valid_ip_address("8.8.8.8")
        True
        >>> is_valid_ip_address("5.7.1.5")  # Version string
        False
        >>> is_valid_ip_address("2.4.6.8")  # Version string
        False
    """
    try:
        # Validate it's a structurally valid IPv4 address
        ipaddress.IPv4Address(value)

        octets = [int(x) for x in value.split(".")]
        first_octet = octets[0]

        # Heuristic: Distinguish between IP addresses and version strings
        # Version strings typically have ALL small octets (e.g., 5.7.1.5, 2.4.6.8)
        # Real IPs usually have some larger octets or follow known patterns

        # Rule 1: Common IP patterns that should always be treated as IPs
        # - 10.x.x.x (private range)
        # - Any IP with first octet >= 20 (public ranges)
        if first_octet == 10 or first_octet >= 20:
            return True

        # Rule 2: Special case for DNS servers with repeated octets
        # 8.8.8.8 (Google), 1.1.1.1 (Cloudflare), 9.9.9.9 (Quad9)
        # These have all identical octets, which is very rare for version strings
        if len(set(octets)) == 1:
            return True

        # Rule 3: For IPs with low first octets (1-9, 11-19), analyze all octets
        # Version strings typically have all or most small numbers (< 20)
        small_octets = sum(1 for octet in octets if octet < 20)

        # If all 4 octets are small (< 20), it's likely a version string
        # (Already handled repeated octets above, so this won't affect 8.8.8.8)
        if small_octets == 4:
            return False

        # If 3 or more octets are small, likely a version string
        # Otherwise, treat as IP (has enough larger octets to be realistic)
        return small_octets < 3
    except (ipaddress.AddressValueError, ValueError, IndexError):
        return False


def sanitize_html(
    html: str,
    *,
    salt: str | None = "auto",
    custom_patterns: str | dict[str, Any] | None = None,
    collector: RedactionCollector | None = None,
    heuristics: HeuristicMode = HeuristicMode.DISABLED,
) -> str:
    """Remove sensitive information from HTML.

    This function sanitizes device HTML to remove PII before inclusion in
    diagnostics or fixture files. It's designed to be thorough while
    preserving data structure for debugging.

    By default, only **known patterns** (MACs, IPs, emails, serial numbers)
    are redacted. Enable heuristics to analyze pipe-delimited values that
    lack field labels (e.g., tagValueList in router HTML).

    Args:
        html: Raw HTML from device
        salt: Salt for hashed redaction. Options:
            - "auto" (default): Random salt, correlates within this call
            - None: Static placeholders (legacy behavior)
            - Any string: Consistent hashing across calls with same salt
            (ignored if collector is provided)
        custom_patterns: Custom patterns to apply. Extends the built-in
            ``pii.patterns``, ``allowlist``, and sensitive-field sets
            (``fields.auto_redact_patterns`` / ``fields.flag_patterns``) for
            THIS CALL ONLY. Options:

            - String: Path to JSON patterns file
            - Dict: Pattern definitions directly (e.g., from modem.yaml)
            - None: Use built-in patterns only

            Field-name extensions reach the inline-script scanner
            (``localStorage.setItem`` / ``sessionStorage.setItem``) via a
            ``ContextVar``-scoped override, so e.g. ``{"fields":
            {"auto_redact_patterns": ["vendorpw"]}}`` causes values associated
            with ``"vendorpw"`` keys in inline scripts to be redacted. Module-
            global patterns are never mutated; concurrent threads / asyncio
            tasks observe their own patterns.
        collector: Optional collector for tracking redactions
        heuristics: How to handle unlabeled pipe-delimited values:
            - DISABLED (default): Skip heuristics, only redact known patterns
            - FLAG: Flag suspicious values for manual review (interactive)
            - REDACT: Auto-redact suspicious values (may over-redact)

    Returns:
        Sanitized HTML with personal info removed

    Example:
        >>> from har_capture.sanitization.report import HeuristicMode
        >>> sanitize_html("MAC: AA:BB:CC:DD:EE:FF")  # doctest: +SKIP
        'MAC: MAC_a1b2c3d4'
        >>> sanitize_html("MAC: AA:BB:CC:DD:EE:FF", salt=None)
        'MAC: ***MAC***'
        >>> # Enable heuristics for pipe-delimited values
        >>> sanitize_html(html, heuristics=HeuristicMode.REDACT)  # doctest: +SKIP
    """
    # Use collector's hasher if provided, otherwise create one
    if collector is not None:
        hasher = collector.hasher
    else:
        hasher = Hasher.create(salt)
        collector = RedactionCollector(hasher=hasher)

    # Enter the field-pattern + header-set scopes so is_sensitive_field() and
    # sanitize_header_value() calls inside the HTML scanner honor custom_patterns.
    # Lazy import: har imports html at module level, so we'd cycle if this were
    # top-level.
    from har_capture.sanitization.har import (
        _FIELD_PATTERNS_CTX,
        _HEADER_SETS_CTX,
        _resolve_field_patterns,
        _resolve_header_sets,
    )

    _field_token = _FIELD_PATTERNS_CTX.set(_resolve_field_patterns(custom_patterns))
    _header_token = _HEADER_SETS_CTX.set(_resolve_header_sets(custom_patterns))
    try:
        return _sanitize_html_impl(
            html,
            hasher=hasher,
            collector=collector,
            custom_patterns=custom_patterns,
            heuristics=heuristics,
        )
    finally:
        _HEADER_SETS_CTX.reset(_header_token)
        _FIELD_PATTERNS_CTX.reset(_field_token)


def _sanitize_html_impl(
    html: str,
    *,
    hasher: Hasher,
    collector: RedactionCollector,
    custom_patterns: str | dict[str, Any] | None,
    heuristics: HeuristicMode,
) -> str:
    """Inner body of :func:`sanitize_html` — runs inside the active field-pattern scope."""
    pii = load_pii_patterns(custom_patterns)
    sensitive = load_sensitive_patterns(custom_patterns)

    # Compile domain-specific safe-value patterns and detectors from loaded sensitive data
    from har_capture.patterns.loader import compile_detectors, compile_safe_value_patterns

    extra_safe_patterns = compile_safe_value_patterns(sensitive)
    compiled_detectors = compile_detectors(sensitive)

    # Lazy imports — must stay inside function body to avoid circular import
    # (har.py imports html.py at module level; html.py needs har.py's field matcher)
    from har_capture.sanitization.har import is_sensitive_field
    from har_capture.sanitization.heuristics import analyze_value

    # 0. The pattern file's other patterns, custom ones included (apply first
    # so they take precedence over the built-in passes).
    html = redact_pattern_file_matches(html, hasher, collector, pattern_file_patterns(custom_patterns))

    # 0b. Web Storage setItem() calls in inline <script> blocks
    # Catches: localStorage.setItem("key", "value") and sessionStorage.setItem("key", "value")
    # Must run BEFORE general PII passes so sensitive-key values are fully replaced
    # (otherwise IP/MAC passes partially mangle values like "http://10.0.1.1/firmware.bin")
    def replace_setitem(match: re.Match[str]) -> str:
        prefix = match.group(1)
        key = match.group(2)
        sep = match.group(3)
        value = match.group(4)
        suffix = match.group(5)

        # Tier A: Key matches sensitive field patterns -> auto-redact value
        if is_sensitive_field(key):
            collector.record_auto_redaction("web_storage")
            redacted = hasher.hash_generic(value, "STORAGE")
            return f"{prefix}{key}{sep}{redacted}{suffix}"

        # Tier B: Value PII (IPs, MACs, emails) is handled by subsequent passes.
        # No action needed here.

        # Tier C: Heuristic analysis on opaque values
        if heuristics != HeuristicMode.DISABLED:
            should_flag, confidence, category, reason = analyze_value(
                value,
                extra_safe_patterns=extra_safe_patterns,
                compiled_detectors=compiled_detectors,
            )
            if should_flag:
                if heuristics == HeuristicMode.REDACT:
                    collector.record_auto_redaction(category)
                    redacted = hasher.hash_sensitive_value(value, category)
                    return f"{prefix}{key}{sep}{redacted}{suffix}"
                if heuristics == HeuristicMode.FLAG:
                    context = f'setItem("{key}", ">>>{value}<<<")'
                    collector.flag_value(value, category, confidence, context, reason)

        return match.group(0)

    html = re.sub(
        r"""((?:local|session)Storage\.setItem\s*\(\s*["'])([^"']+)(["']\s*,\s*["'])([^"']+)(["']\s*\))""",
        replace_setitem,
        html,
        flags=re.IGNORECASE,
    )

    # Idempotency boundary: passes that emit a `PREFIX_<hash>` placeholder skip
    # values `is_redacted()` already recognizes, so re-sanitizing is a no-op and
    # a placeholder can never be re-hashed into a compounding
    # `SERIAL_<hash>_<hash>` chain. The format-preserving passes below (MAC, IPs,
    # IPv6, email) deliberately do NOT take that guard: their placeholders are
    # valid-looking values in reserved ranges, indistinguishable from real ones.
    # `02:aa:bb:cc:dd:ee` is a legitimate locally-administered MAC and
    # `10.255.62.183` a legitimate private address — skipping them to buy
    # cosmetic stability would leak real values. They stay non-idempotent by
    # design: the guard would pass a real address through, a named leak.
    # 1. MAC Addresses (various formats: XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX)
    def replace_mac(match: re.Match[str]) -> str:
        if is_constant_mac(match.group(0)):
            return match.group(0)
        collector.record_auto_redaction("mac_address")
        return hasher.hash_mac(match.group(0))

    html = MAC_RE.sub(replace_mac, html)

    # 2. Labeled serials, inline, in sibling elements and table cells (redact_labeled_serials).
    html = redact_labeled_serials(html, hasher, collector, custom_patterns)

    # 2d. WPS / pairing / default PIN — 8-digit value anchored by a known label.
    # Pure-digit values can't be flagged heuristically (the universal `^\d+$`
    # safe pattern would have to be relaxed, drowning the review UI in counter
    # noise). The label is what makes the regex layer's 100% confidence bar
    # achievable. See docs/ARCHITECTURE.md § Confidence boundary.
    # Tag chain and separator handling mirror pass 2: whitespace-tolerant
    # sibling-element matching, with the separator + tag run preserved.
    def replace_wps_pin(match: re.Match[str]) -> str:
        if is_redacted(match.group(3), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("wps_pin")
        label = match.group(1)
        sep = match.group(2)
        pin = match.group(3)
        return f"{label}{sep}{hasher.hash_generic(pin, 'PIN')}"

    html = WPS_PIN_LABEL_RE.sub(replace_wps_pin, html)

    # 2c. JavaScript serial number variables
    # Matches: names containing serial+number/num/no (e.g., serialNumber, serial_num, SerialNo)
    # Matches: names ending with "serial" (e.g., deviceSerial, modem_serial)
    # Does NOT match: serial+Port, serial+Protocol, serial+Baud, serialization, serialized
    def replace_js_serial(match: re.Match[str]) -> str:
        if is_redacted(match.group(4), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("serial_number")
        label = match.group(1)
        sep = match.group(2)
        quote1 = match.group(3)
        quote2 = match.group(5)
        return f"{label}{sep}{quote1}{hasher.hash_generic(match.group(4), 'SERIAL')}{quote2}"

    html = re.sub(
        r'\b(?=\w*serial[-_]?(?:num(?:ber)?|no)|\w+serial\b)(\w+(?:-(?:num(?:ber)?|no)\w*)?)\s*([=:])\s*(["\'])([^"\']+)(["\'])',
        replace_js_serial,
        html,
        flags=re.IGNORECASE,
    )

    # 2e. Vendor-format serials as standalone tokens — delimiter-aware.
    # Netgear firmware ships the serial inside pipe-delimited blobs
    # (RouterStatus.htm tagValueList) where no label exists for passes 2-2c
    # to anchor on, and FLAG-mode review is the only thing between the raw
    # serial and the shared artifact (a CM2500 capture shipped it that way). A
    # high-confidence serial_number detector asserts a vendor layout tight
    # enough for the scanner pipeline's 100%-confidence bar, so those
    # formats auto-redact here. Token extraction bounds the match at
    # delimiters; a serial-shaped substring of a longer token never fires.
    html = redact_vendor_serials(html, compiled_detectors, hasher, collector)

    # 3. Account/Subscriber IDs (ACCOUNT_LABEL_RE). The label, separator and
    # any tags before the value are kept as written and only the value is
    # replaced, so the markup around it survives. A value the allowlist
    # recognizes is kept — check_for_pii's test, so the two agree.
    def replace_account(match: re.Match[str]) -> str:
        value = match.group(2)
        if is_redacted(value, custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("account")
        return f"{match.group(1)}{hasher.hash_generic(value, 'ACCOUNT')}"

    html = ACCOUNT_LABEL_RE.sub(replace_account, html)

    # 6. IPv6 Addresses (full and compressed) — run ahead of passes 4 and 5, so
    # an IPv4-mapped address (`::ffff:1.2.3.4`) is hashed as one address. A
    # candidate that is not a host address (the clock time "12:34:56", `::`,
    # `::1`) stays.
    def replace_ipv6(match: re.Match[str]) -> str:
        text: str = match.group(0)
        if not is_ipv6_host_address(text):
            return text
        collector.record_auto_redaction("ipv6")
        return hasher.hash_ipv6(text)

    html = IPV6_RE.sub(replace_ipv6, html)

    # 4. Private IP addresses (keep common gateway IPs for context). A match
    # with an octet over 255 (`192.168.1.999`) is not an address and stays,
    # as on the string-pattern path (is_private_ip_in_range).
    preserved_ips = set(pii.get("preserved_gateway_ips", []))

    def replace_private_ip(match: re.Match[str]) -> str:
        ip = match.group(0)
        if (
            ip in preserved_ips
            or not is_private_ip_in_range(ip)
            or is_dash_glued_version(match.string, match.start())
        ):
            return ip
        collector.record_auto_redaction("private_ip")
        return hasher.hash_ip(ip, is_private=True)

    html = PRIVATE_IP_RE.sub(replace_private_ip, html)

    # 5. Public IP addresses (any non-private, non-localhost IP)
    def replace_public_ip(match: re.Match[str]) -> str:
        ip = match.group(0)
        # Validate it's actually an IP, not a version string
        if not is_valid_ip_address(ip) or is_dash_glued_version(match.string, match.start()):
            return ip  # Preserve version strings
        collector.record_auto_redaction("public_ip")
        return hasher.hash_ip(ip, is_private=False)

    html = PUBLIC_IP_RE.sub(replace_public_ip, html)

    # 7. Passwords/Passphrases in HTML forms or text. In script code only a
    # literal is replaced (labeled_literal); the rest of the value stays.
    def replace_password(match: re.Match[str]) -> str:
        literal = labeled_literal(match, code)
        if literal is None or is_redacted(literal, custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("password")
        rest = match.group(3)[len(literal) :]
        return f"{match.group(1)}{match.group(2)}{hasher.hash_generic(literal, 'PASS')}{rest}"

    code = ScriptCode(html)
    html = PASSWORD_FIELD_RE.sub(replace_password, html)

    # 7-key. A bare `key` label: offered for review, never replaced here.
    code = ScriptCode(html)
    for match in KEY_FIELD_RE.finditer(html):
        literal = labeled_literal(match, code)
        if literal is not None and not is_redacted(literal, custom_patterns):
            collector.flag_value(
                literal,
                "credential",
                ConfidenceLevel.LOW,
                match.group(0)[:80],
                "Value after a bare 'key' label: a key or a script variable",
            )

    # 7a. SSID labels in HTML text (<p>SSID: MyNetwork</p>). In script code
    # only a literal is replaced (labeled_literal): `var ssid = rows[i + 0];`
    # is the page's code, not a network name.
    # The separator group holds the spaces around `:` or `=`, so they survive.
    def replace_ssid_text(match: re.Match[str]) -> str:
        literal = labeled_literal(match, code)
        if literal is None or is_redacted(literal, custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("wifi")
        label = match.group(1)
        sep = match.group(2)
        rest = match.group(3)[len(literal) :]
        return f"{label}{sep}{_network_name_placeholder(literal, hasher, collector)}{rest}"

    html = re.sub(
        r'\b(SSID|Network\s*Name)(\s*[=:]\s*)([^\s<>"\']+)',
        replace_ssid_text,
        html,
        flags=re.IGNORECASE,
    )

    # 7b. JavaScript object password fields (password_24g: 'value', guest_password: 'value')  # pragma: allowlist secret
    def replace_js_password(match: re.Match[str]) -> str:
        if is_redacted(match.group(4), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("password")
        label = match.group(1)
        sep = match.group(2)
        quote1 = match.group(3)
        quote2 = match.group(5)
        return f"{label}{sep}{quote1}{hasher.hash_generic(match.group(4), 'PASS')}{quote2}"

    html = re.sub(
        r'\b(?=\w*password)(\w+)\s*([=:])\s*(["\'])([^"\']+)(["\'])',
        replace_js_password,
        html,
        flags=re.IGNORECASE,
    )

    # 7c. Sibling-element sticker labels (Device Label Information block).
    # The value lives in its own element rather than inline after the label, so
    # the inline passes above cannot reach it: their value class stops at `<`.
    # Runs after passes 7/7a/7b so an already-redacted inline match is not
    # re-processed; it is otherwise independent of them. The label run and the
    # value element's opening tag are re-emitted verbatim (mirroring passes 2
    # and 2d), so redaction replaces only the value and sanitized fixtures keep
    # their DOM structure.
    #
    # A default Wi-Fi password printed on the device sticker is a live
    # credential, not device metadata: XB7/XB10 captures reached a public issue
    # with it in plain text. The default SSID is redacted
    # alongside it — the pair together identifies the household's network, and
    # the SSID is what makes the password usable.
    html = redact_structural_credentials(html, hasher, collector, custom_patterns)

    # 8. Password input fields
    def replace_password_input(match: re.Match[str]) -> str:
        if is_redacted(match.group(2), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("password")
        prefix = match.group(1)
        suffix = match.group(3)
        return f"{prefix}{hasher.hash_generic(match.group(2), 'PASS')}{suffix}"

    html = PASSWORD_INPUT_RE.sub(replace_password_input, html)

    # 8b. SSID input fields (input following SSID label)
    # Matches: <label>...SSID...</label><input value="...">
    def replace_ssid_input(match: re.Match[str]) -> str:
        if is_redacted(match.group(3), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("wifi")
        prefix = match.group(1)
        value_start = match.group(2)
        value_end = match.group(4)
        return (
            f"{prefix}{value_start}{_network_name_placeholder(match.group(3), hasher, collector)}{value_end}"
        )

    html = re.sub(
        rf"""(<label>[^<]*SSID[^<]*</label>\s*<input{_TAG_RUN})(value={_QUOTE})([^"'\\>]+)({_QUOTE})""",
        replace_ssid_input,
        html,
        flags=re.IGNORECASE,
    )

    # 9. Session tokens/cookies (long alphanumeric strings)
    def replace_token(match: re.Match[str]) -> str:
        literal = labeled_literal(match, code, SESSION_TOKEN_MIN_LENGTH)
        if literal is None or is_redacted(literal, custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("token")
        rest = match.group(3)[len(literal) :]
        return f"{match.group(1)}{match.group(2)}{hasher.hash_generic(literal, 'TOKEN')}{rest}"

    code = ScriptCode(html)
    html = SESSION_TOKEN_RE.sub(replace_token, html)

    # 10. CSRF tokens in meta tags
    def replace_csrf(match: re.Match[str]) -> str:
        if is_redacted(match.group(2), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("csrf")
        prefix = match.group(1)
        suffix = match.group(3)
        return f"{prefix}{hasher.hash_generic(match.group(2), 'CSRF')}{suffix}"

    html = CSRF_META_RE.sub(replace_csrf, html)

    # 11. Email addresses (RFC 5321 simplified)
    def replace_email(match: re.Match[str]) -> str:
        collector.record_auto_redaction("email")
        return hasher.hash_email(match.group(0))

    # Pattern supports: user@domain.tld, user.name+tag@sub.domain.co.uk
    html = sub_emails(replace_email, html)

    # 12. Config file paths (may contain ISP/customer identifiers)
    def replace_config(match: re.Match[str]) -> str:
        if is_redacted(match.group(2), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("config")
        label = match.group(1)
        return f"{label}: {hasher.hash_generic(match.group(2), 'CONFIG')}"

    html = re.sub(
        r"(Config\s*File\s*Name|config\s*file)\s*[:\s=]+([^\s<>]+\.cfg)",
        replace_config,
        html,
        flags=re.IGNORECASE,
    )

    # 13. Password script variables a pattern file names (script_variables.password)
    def replace_script_password(match: re.Match[str]) -> str:
        value = match.group("script_value")
        if is_redacted(value, custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("password")
        return f"{match.group('script_head')}{hasher.hash_generic(value, 'PASS')}{match.group('script_tail')}"

    for variable_re in compile_script_variables(sensitive, "password"):
        html = variable_re.sub(replace_script_password, html)

    # 13b. Pipe-delimited values the page's own script writes into a password-
    # or SSID-named sink, or into an SSID or Device Name column
    # (redact_pipe_sink_values).
    html = redact_pipe_sink_values(html, hasher, collector, custom_patterns)

    # 14. Pipe-delimited script variables a pattern file names
    # (script_variables.pipe_delimited): Wi-Fi credentials and device names
    safe_values = set(v.lower() for v in sensitive.get("tagValueList", {}).get("safe_values", []))

    def sanitize_pipe_blob(blob: re.Match[str]) -> list[tuple[int, int, str]]:
        """Sanitize a pipe-delimited blob's values, as ``(offset, length, placeholder)`` edits.

        Reads the blob's whole chain of literals (``read_pipe_blob``) and
        delegates each value to ``_sanitize_pipe_value()`` without its
        surrounding whitespace; an edit replaces the value alone, in the
        literal that holds it, so the blob's spacing is kept.
        """
        fields = read_pipe_blob(html, blob)
        values = [raw for raw, _ in fields]
        commented = in_comment(html, blob.start(), script_code)
        sanitized_values: list[str] = []
        edits: list[tuple[int, int, str]] = []
        for raw, at in fields:
            stripped = raw.strip()
            if not stripped:
                sanitized_values.append(stripped)
                continue
            result = _sanitize_pipe_value(
                stripped,
                hasher=hasher,
                collector=collector,
                safe_values=safe_values,
                extra_safe_patterns=extra_safe_patterns,
                compiled_detectors=compiled_detectors,
                heuristics=heuristics,
                values_context=sanitized_values,
                value_index=len(sanitized_values),
                all_values=values,
                commented=commented,
            )
            sanitized_values.append(result)
            if result != stripped:
                edits.append((at + raw.index(stripped), len(stripped), result))
        return edits

    for variable_re in compile_script_variables(sensitive, "pipe_delimited"):
        script_code = ScriptCode(html)
        edits = [edit for blob in variable_re.finditer(html) for edit in sanitize_pipe_blob(blob)]
        html = _apply_edits(html, edits)

    # 15. SSID fields in JavaScript objects (ssid_24g: 'value', guest_ssid: 'value')
    def replace_js_ssid(match: re.Match[str]) -> str:
        if is_redacted(match.group(4), custom_patterns):
            return match.group(0)
        collector.record_auto_redaction("wifi")
        label = match.group(1)
        sep = match.group(2)
        quote1 = match.group(3)
        quote2 = match.group(5)
        return f"{label}{sep}{quote1}{_network_name_placeholder(match.group(4), hasher, collector)}{quote2}"

    html = re.sub(
        r'\b(?=\w*ssid)(\w+)\s*([=:])\s*(["\'])([^"\']+)(["\'])',
        replace_js_ssid,
        html,
        flags=re.IGNORECASE,
    )

    return html


def redact_structural_credentials(
    content: str,
    hasher: Hasher,
    collector: RedactionCollector,
    custom_patterns: str | dict[str, Any] | None = None,
) -> str:
    """Redact structurally-located credentials and network names (pass 7c).

    All four patterns share a shape: group 1 is the markup run up to the value
    (re-emitted verbatim so the DOM survives), group 2 is the value. Whether the
    located text is actually sensitive is decided by
    :func:`is_structural_value_sensitive`, the same predicate ``validate`` and
    :func:`check_for_pii` use.

    Exposed separately from :func:`sanitize_html` because ``validate`` checks
    **every** response body while ``sanitize_html`` runs only for HTML/XML
    mime types. A body carrying this markup under any other mime type would
    otherwise be flagged as an error that no sanitize run could clear.

    Args:
        content: Text to scan (HTML, or any body that may embed it)
        hasher: Hasher for placeholder generation
        collector: Redaction collector for counts
        custom_patterns: Optional path to custom patterns file

    Returns:
        Content with structurally-located credentials replaced
    """

    def make_replacer(prefix: str, category: str) -> Any:
        def replace(match: re.Match[str]) -> str:
            value = match.group(2)
            if not is_structural_value_sensitive(value, custom_patterns):
                return match.group(0)
            collector.record_auto_redaction(category)
            if prefix == "WIFI":
                return f"{match.group(1)}{_network_name_placeholder(value, hasher, collector)}"
            return f"{match.group(1)}{hasher.hash_generic(value, prefix)}"

        return replace

    content = SIBLING_PASSWORD_RE.sub(make_replacer("PASS", "password"), content)
    content = SIBLING_SSID_RE.sub(make_replacer("WIFI", "wifi"), content)
    content = SSID_ATTRIBUTE_RE.sub(make_replacer("WIFI", "wifi"), content)

    def replace_select(match: re.Match[str]) -> str:
        return SSID_OPTION_RE.sub(make_replacer("WIFI", "wifi"), match.group(0))

    return SSID_SELECT_RE.sub(replace_select, content)


# A pipe-delimited blob carries no labels, but the page's own script says what
# a position holds when it writes that position into a named control:
#
#     function InitTagValue() {
#         var tagValueList = '0|Good|| |MyNet|MyNet-5G|hunter2hunter2|…';
#         return tagValueList.split("|");
#     }
#     function InitUpdateView(tagValues) {
#         $('#wiressSSID1').html(tagValues[4]);
#         $('#wirelessPassword1').html(tagValues[6]);
#         document.getElementsByName("passphrase")[0].value = piplineDecode(tagValues[6]);
#     }
#     InitUpdateView(InitTagValue());
#
# The blob is bound to the function that indexes it by the call that passes
# one to the other, so two blobs on one page never share an index, and the
# index is read from the page, so a firmware that moves a field moves the
# redaction with it. Anything the binding cannot follow yields no sink, and
# the value stays with pass 14's heuristics.
_FUNCTION_RE = re.compile(r"\bfunction\s+([\w$]+)\s*\(([^)]*)\)\s*\{")
# The name a sink carries: a credential label (PASSWORD_FIELD_RE's, or a bare
# `key` followed by a number: Netgear's WEP keys `KEY1`…`KEY4`) or an SSID name
# (SSID_ATTRIBUTE_RE's), followed by nothing but a number, `Hidden` and a radio
# band; or a password-recovery answer (`answer1`), followed by a number.
# `passwordId` (a help page's sample), `ssid_sel`, `ssid_bc_enable`, `keyword`
# and `group_key_update_interval` name something else; `bssid` is a MAC.
_PIPE_SINK_BAND = r"\d*(?:[-_]?(?:an|2g|5g|6g|24g))*"
_PIPE_SINK_NAME_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "password",
        re.compile(
            r"[\w$-]*?(?:password|passphrase|psk|wpa[0-9]*key|(?<=[A-Za-z0-9_])key|key(?=\d))\d*(?:hidden)?"
            + _PIPE_SINK_BAND,
            re.IGNORECASE,
        ),
    ),
    ("answer", re.compile(r"[\w$-]*?answer\d*", re.IGNORECASE)),
    (
        "ssid",
        re.compile(
            r"[\w$-]*?(?:(?<!b)ssid|wifi_ntwrk|wifi[-_]?network|priwifinet|wireless[-_]?name)"
            + _PIPE_SINK_BAND,
            re.IGNORECASE,
        ),
    ),
)
# A sink is a write of one constant index, alone or inside calls
# (`piplineDecode(tagValues[6])`), into a control or variable the script names:
# `getElementsByName("N")[0].value =`, `getElementById("N").innerHTML =`,
# `$('#N').html(`, `cf.N.value =`, `var N =`.
_PIPE_SINK_TARGET = (
    r"(?:getElementsByName\(\s*[\"'](?P<by_name>[\w$-]+)[\"']\s*\)\s*\[\s*\d+\s*\]\s*\.\s*(?:value|innerHTML)\s*=\s*"
    r"|getElementById\(\s*[\"'](?P<by_id>[\w$-]+)[\"']\s*\)\s*\.\s*(?:value|innerHTML)\s*=\s*"
    r"|\$\(\s*[\"']#(?P<by_selector>[\w$-]+)[\"']\s*\)\s*\.\s*(?:html|val|text)\(\s*"
    r"|(?<![\w$.\])])(?:var\s+)?(?:[\w$]+\.)*?(?P<by_variable>[A-Za-z_$][\w$]*)(?:\.value)?\s*=\s*)"
    r"(?:[\w$.]+\(\s*)*"
)
_PIPE_SINK_READ = r"\[\s*(?P<index>\d+)\s*\](?=[\s)]*(?:;|$))"
# A row read is a variable the script names, assigned one field of every row:
# `var ssid = rows[firstCellIdx + 0];` with `var firstCellIdx = 1 + (j * 7);`,
# or `var ssid = decode(tagValues[1 + i * 7 + 0]);`. The index is a start plus
# a stride times the loop variable (`linear_index`), so the field sits at
# start, start + stride, start + 2 * stride, … to the end of the blob.
_PIPE_ROW_RE = re.compile(
    r"(?<![\w$.\])])(?:var\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:[\w$.]+\(\s*)*(?P<array>[\w$]+)"
    r"\[(?P<expression>[^\[\];\n]*)\](?=[\s)]*(?:;|$))",
    re.MULTILINE,
)
_PIPE_ASSIGNMENT_RE = re.compile(
    r"(\bfor\s*\(\s*)?(?<![\w$.])(?:var\s+)?([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^;\n]+)"
)
_PIPE_SPLIT_RE = re.compile(
    r"(?<![\w$.])(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*[\w$]+\.split\(\s*[\"']\|[\"']\s*\)"
)
_INDEX_TOKEN_RE = re.compile(r"\s*(?:(\d+)|([A-Za-z_$][\w$]*)|([+*()]))")
# A table read is a row callback handed, with the blob, to a function that
# draws a table: `drawTable('apTable', tagValues, onAddRowCB)`. The callback
# takes the blob and a row's first index among its parameters and fills one
# cell per column (`cells[0] = decode(tags[firstCellIdx + 0]);`); the header
# row of the table with that id says what a column is ("Network Name"). Rows
# are laid out as that function lays them: a count first, then equal rows.
_PIPE_TABLE_CALL = (
    r"(?<![\w$.])[\w$]+\(\s*[\"'](?P<table>[\w-]+)[\"']\s*,\s*{parameter}\s*,\s*(?P<callback>[\w$]+)\s*\)"
)
_PIPE_TABLE_CELL_RE = re.compile(
    r"(?<![\w$.])[\w$]+\s*\[\s*(?P<column>\d+)\s*\]\s*=\s*(?:[\w$.]+\(\s*)*"
    r"(?P<array>[\w$]+)\[\s*(?P<base>[A-Za-z_$][\w$]*)\s*(?:\+\s*(?P<offset>\d+)\s*)?\]"
)
# A row written as markup: a view adds each row's cells to a string
# (`AppendRowText += '<td><span>' + decode(tagValues[i * 5 + 2]) + '</span></td>';`)
# and puts the string after the last row of a table it names
# (`$('#online_list_table tr:last').after(AppendRowText);`). The cell a read
# sits in is counted from the `<td>`s written since the row's `<tr>`; the
# first row of that table heads the column.
_PIPE_MARKUP_TARGET_RE = re.compile(
    r"\$\(\s*([\"'])#(?P<table>[\w-]+)(?![\w-])[^\"'\n]*\1\s*\)\s*\.\s*(?:after|append)\("
    r"\s*(?P<variable>[A-Za-z_$][\w$]*)\s*\)"
)
_PIPE_MARKUP_LEXEME = (
    r"(?P<string>'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")"
    r"|(?<![\w$.])(?P<read>{parameter}\s*\[(?P<expression>[^\[\];\n]*)\])"
    r"|(?P<end>;)|[\w$]+|[^'\";\w$]+|['\"]"
)
_PIPE_MARKUP_TAG_RE = re.compile(r"<(\\?/)?t([dhr])\b", re.IGNORECASE)
# A read is the cell's value when it fills the cell alone, inside calls or
# not, between two tags: `…><span>' + decode(tagValues[…]) + '</span>…`. A read
# compared (`(tagValues[…] == "1") ? …`) or joined to other text
# (`tagValues[…] + ' dBm'`) is not.
_PIPE_MARKUP_BEFORE_RE = re.compile(r">[\"']\s*\+\s*(?:[\w$.]+\(\s*)*$")
_PIPE_MARKUP_AFTER_RE = re.compile(r"[\s)]*(?:\+\s*[\"']\\?<|;|$)")
_TABLE_CELL_RE = re.compile(r"<t[dh]\b" + _TAG_RUN + r">(.*?)</t[dh]\s*>", re.IGNORECASE | re.DOTALL)
_TABLE_ROW_END_RE = re.compile(r"</tr\s*>", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^<>]*>")


def _table_open(table: str) -> re.Pattern[str]:
    """The opening tag of the table with this id, its attribute run stopping at the id (``_tag_run_to``)."""
    identifier = r"\bid\s*=\s*[\"']?" + re.escape(table) + r"(?![\w-])[\"']?"
    return re.compile(r"<table\b" + _tag_run_to(identifier) + identifier + _TAG_RUN + r">", re.IGNORECASE)


# A column heading that names what its cells hold: a network (pass 7a's SSID
# labels; `BSSID` is a MAC) or a device on the network.
_COLUMN_HEADING_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssid", re.compile(r"(?<![A-Za-z])(?:SSID|Network\s*Name)(?![A-Za-z])", re.IGNORECASE)),
    ("device", re.compile(r"(?<![A-Za-z])Device\s*Name(?![A-Za-z])", re.IGNORECASE)),
)
# How many names deep an index is followed (`a` = `b + 1`, `b` = `i * 7`).
_INDEX_NAME_DEPTH = 3
# The longest index expression read. A real one is a few terms; a longer one is
# not read, so nesting cannot run the reader out of stack.
_INDEX_MAX_LENGTH = 100
# A row is at least this many fields: a stride of one is every field of the blob.
_PIPE_ROW_MIN_STRIDE = 2
# Bounds no real page nears, so a hostile one cannot multiply the work: the
# row layouts, views and tables read for one function, and the functions tried
# as the one a blob sits in.
_PIPE_ROW_LIMIT = 16
_PIPE_VIEW_LIMIT = 16
_PIPE_TABLE_LIMIT = 16
_PIPE_ENCLOSING_LIMIT = 16
# A numeric passphrase is at least this long (WPA's minimum); a shorter number
# in a credential-named sink is an index or an interval.
_PIPE_SINK_MIN_NUMERIC_PASSWORD = 8
PIPE_SINK_PREFIXES = {
    "password": "PASS",  # pragma: allowlist secret
    "answer": "PASS",
    "ssid": "WIFI",
    "device": "DEVICE",
}
PIPE_SINK_CATEGORIES = {
    "password": "password",  # pragma: allowlist secret
    "answer": "password",  # pragma: allowlist secret
    "ssid": "wifi",
    "device": "device_name",
}
# The kinds whose copies elsewhere are offered for review (Pass 1d). A device
# name or a recovery answer is often a word other text also holds (`iPhone`,
# `blue`), so it only feeds the Pass 1b sweep.
_PIPE_SINK_REVIEW_AS = {
    "password": REVIEW_CATEGORY_BY_PREFIX["PASS"],
    "ssid": REVIEW_CATEGORY_BY_PREFIX["WIFI"],
}


def pipe_sink_kind(name: str) -> str | None:
    """Return ``"password"``, ``"answer"`` or ``"ssid"`` when a sink's name says it holds one, else ``None``."""
    for kind, name_re in _PIPE_SINK_NAME_RES:
        if name_re.fullmatch(name):
            return kind
    return None


def linear_index(
    expression: str, definitions: Callable[[str], str | None], depth: int = 0
) -> tuple[int, int] | None:
    """Read an index expression as ``(start, stride)``: ``start + stride * i`` for one loop variable ``i``.

    The expression holds integers, names, ``+``, ``*`` and parentheses. A name
    ``definitions`` resolves is replaced by its own expression
    (``firstCellIdx`` by ``1 + (j * 7)``); one it does not is the loop
    variable. ``None`` for anything else: another operator, two loop
    variables, a variable times a variable, or names defined in a circle.

    Args:
        expression: The text between an index's brackets
        definitions: Returns the expression a name was assigned, or None
        depth: Names resolved so far on the way to this expression
    """
    if len(expression) > _INDEX_MAX_LENGTH:
        return None
    tokens: list[tuple[str, str, str]] = []
    position = 0
    while position < len(expression.rstrip()):
        token = _INDEX_TOKEN_RE.match(expression, position)
        if token is None:
            return None
        tokens.append((token.group(1), token.group(2), token.group(3)))
        position = token.end()
    cursor = 0
    variable: list[str] = []

    def atom() -> tuple[int, int] | None:
        nonlocal cursor
        if cursor >= len(tokens):
            return None
        number, name, operator = tokens[cursor]
        cursor += 1
        if number:
            return int(number), 0
        if name:
            defined = definitions(name)
            if defined is not None:
                return linear_index(defined, definitions, depth + 1) if depth < _INDEX_NAME_DEPTH else None
            variable.append(name)
            return 0, 1
        if operator != "(":
            return None
        inner = total()
        if inner is None or cursor >= len(tokens) or tokens[cursor][2] != ")":
            return None
        cursor += 1
        return inner

    def product() -> tuple[int, int] | None:
        nonlocal cursor
        left = atom()
        while left is not None and cursor < len(tokens) and tokens[cursor][2] == "*":
            cursor += 1
            right = atom()
            if right is None or (left[1] and right[1]):
                return None
            factor, other = (left, right) if left[1] == 0 else (right, left)
            left = (factor[0] * other[0], factor[0] * other[1])
        return left

    def total() -> tuple[int, int] | None:
        nonlocal cursor
        left = product()
        while left is not None and cursor < len(tokens) and tokens[cursor][2] == "+":
            cursor += 1
            right = product()
            if right is None:
                return None
            left = (left[0] + right[0], left[1] + right[1])
        return left

    result = total()
    if result is None or cursor != len(tokens) or len(set(variable)) > 1:
        return None
    return result


@dataclass
class _PipeLayout:
    """What a page's script says about the blobs of one function: where the named values sit."""

    constants: dict[int, str] = field(default_factory=dict)  # position -> kind (a sink)
    rows: dict[tuple[int, int], str] = field(default_factory=dict)  # (start, stride) -> kind (a row read)
    columns: dict[int, str] = field(default_factory=dict)  # offset in a table row -> kind (a headed column)

    def add(self, position: int, kind: str) -> None:
        """Record a sink. A position two sinks disagree on is a password: the stricter reading."""
        if self.constants.get(position) != "password":
            self.constants[position] = kind


class PipeSinks:
    """The positions of a page's pipe-delimited blobs that its own script writes into a named sink.

    Every scan is one pass over the text or over one function's body, and its
    result is kept, so a page with many blobs, calls or reads costs no more
    than its length.
    """

    def __init__(self, text: str, code: ScriptCode | None = None) -> None:
        self._text = text
        self._code = code if code is not None else ScriptCode(text)
        self._functions: list[tuple[int, str, list[str]]] | None = None
        self._ends: dict[int, int] = {}
        self._layouts: dict[int, _PipeLayout] = {}
        self._headings: dict[str, dict[int, str]] = {}

    def _scan(self) -> list[tuple[int, str, list[str]]]:
        """Every function declared in script code, as ``(body_start, name, parameters)``, in order."""
        if self._functions is None:
            self._functions = [
                (
                    match.end(),
                    match.group(1),
                    [parameter.strip() for parameter in match.group(2).split(",") if parameter.strip()],
                )
                for match in _FUNCTION_RE.finditer(self._text)
                if self._code.contains(match.start())
            ]
        return self._functions

    def _end(self, body_start: int) -> int:
        if body_start not in self._ends:
            self._ends[body_start] = self._code.block_end(body_start - 1)
        return self._ends[body_start]

    def _named(self, name: str) -> tuple[int, list[str]] | None:
        """The function declared with this name: the last one, as a script runs it."""
        for body_start, declared, parameters in reversed(self._scan()):
            if declared == name:
                return body_start, parameters
        return None

    def _enclosing(self, offset: int) -> tuple[int, str] | None:
        """The innermost function whose body holds ``offset``, among the nearest declared before it."""
        functions = self._scan()
        last = bisect.bisect_right([body_start for body_start, _, _ in functions], offset)
        for body_start, name, _ in reversed(functions[max(last - _PIPE_ENCLOSING_LIMIT, 0) : last]):
            if offset < self._end(body_start):
                return body_start, name
        return None

    def kinds_at(self, offset: int, fields: Sequence[str]) -> dict[int, str]:
        """Map each sink-named position of the blob assigned at ``offset`` to its kind.

        The kind is ``"password"``, ``"answer"``, ``"ssid"`` or ``"device"``;
        ``fields`` is the blob, split. Empty when the assignment is not script code (a commented-out
        firmware example) or sits in no function. Positions come from the
        function the blob's own is passed to (its sinks, row reads and table
        reads) and from row reads of the split blob in the blob's own function.
        """
        if not self._code.contains(offset):
            return {}
        source = self._enclosing(offset)
        if source is None:
            return {}
        if source[0] not in self._layouts:
            self._layouts[source[0]] = self._read_layout(*source)
        layout = self._layouts[source[0]]

        kinds: dict[int, str] = {}
        # A table is laid out as the function that draws it lays it out: a row
        # count, then that many equal rows, less an empty field after a
        # trailing delimiter.
        total = len(fields) - 1 - (not fields[-1].strip())
        rows = int(fields[0]) if fields[0].strip().isdigit() else 0
        if layout.columns and rows >= 1 and total % rows == 0 and total // rows >= _PIPE_ROW_MIN_STRIDE:
            stride = total // rows
            for column, kind in layout.columns.items():
                if column < stride:
                    kinds.update(dict.fromkeys(range(1 + column, len(fields), stride), kind))
        # A position two readings disagree on is a password: the stricter one.
        for (start, stride), kind in sorted(layout.rows.items(), key=lambda row: row[1] == "password"):
            kinds.update(dict.fromkeys(range(start, len(fields), stride), kind))
        kinds.update(
            {
                position: kind
                for position, kind in layout.constants.items()
                if kinds.get(position) != "password"
            }
        )
        return kinds

    def _read_layout(self, source_start: int, source: str) -> _PipeLayout:
        """Read what the script says about the blobs of the function ``source``."""
        layout = _PipeLayout()
        source_end = self._end(source_start)
        arrays = {
            split.group(1)
            for split in _PIPE_SPLIT_RE.finditer(self._text, source_start, source_end)
            if self._code.contains(split.start())
        }
        self._read_rows(source_start, source_end, arrays, layout)
        views = {
            call.group(1)
            for call in re.finditer(
                r"(?<![\w$.])([\w$]+)\(\s*" + re.escape(source) + r"\(\s*\)\s*\)", self._text
            )
            if self._code.contains(call.start())
        }
        for view in sorted(views)[:_PIPE_VIEW_LIMIT]:
            declared = self._named(view)
            if declared is None or not declared[1]:
                continue
            start, parameter = declared[0], declared[1][0]
            end = self._end(start)
            self._read_sinks(start, end, parameter, layout)
            self._read_rows(start, end, {parameter}, layout)
            self._read_tables(start, end, parameter, layout)
            self._read_markup_rows(start, end, parameter, layout)
        return layout

    def _read_sinks(self, start: int, end: int, parameter: str, layout: _PipeLayout) -> None:
        sink_re = re.compile(_PIPE_SINK_TARGET + re.escape(parameter) + _PIPE_SINK_READ, re.MULTILINE)
        for sink in sink_re.finditer(self._text, start, end):
            if not (self._code.contains(sink.start()) and self._code.contains(sink.start("index"))):
                continue
            name = (
                sink.group("by_name")
                or sink.group("by_id")
                or sink.group("by_selector")
                or sink.group("by_variable")
            )
            kind = pipe_sink_kind(name)
            if kind is not None:
                layout.add(int(sink.group("index")), kind)

    def _read_rows(self, start: int, end: int, arrays: set[str], layout: _PipeLayout) -> None:
        """Add the row a named variable reads from one of ``arrays`` (``linear_index``)."""
        if not arrays:
            return
        definitions = self._definitions(start, end)
        indexes: dict[str, tuple[int, int] | None] = {}
        for read in _PIPE_ROW_RE.finditer(self._text, start, end):
            kind = pipe_sink_kind(read.group("name"))
            if kind is None or read.group("array") not in arrays or not self._code.contains(read.start()):
                continue
            expression = read.group("expression")
            if expression not in indexes:
                indexes[expression] = linear_index(expression, definitions.get)
            index = indexes[expression]
            if index is None or index[1] < _PIPE_ROW_MIN_STRIDE or len(layout.rows) >= _PIPE_ROW_LIMIT:
                continue
            if layout.rows.get(index) != "password":
                layout.rows[index] = kind

    def _definitions(self, start: int, end: int) -> dict[str, str]:
        """Each name the function ``[start, end)`` assigns, as the expression it last assigned it.

        A loop header's own assignment (`for (j = 0; …`) starts the loop
        variable; it does not define it.
        """
        return {
            assigned.group(2): assigned.group(3)
            for assigned in _PIPE_ASSIGNMENT_RE.finditer(self._text, start, end)
            if assigned.group(1) is None and self._code.contains(assigned.start(2))
        }

    def _read_markup_rows(self, start: int, end: int, parameter: str, layout: _PipeLayout) -> None:
        """Add the row a view writes as markup into a headed column of a table it names."""
        targets = {
            (target.group("table"), target.group("variable"))
            for target in _PIPE_MARKUP_TARGET_RE.finditer(self._text, start, end)
            if self._code.contains(target.start())
        }
        token_re = re.compile(_PIPE_MARKUP_LEXEME.format(parameter=re.escape(parameter)))
        definitions: dict[str, str] | None = None
        for table, variable in sorted(targets)[:_PIPE_TABLE_LIMIT]:
            columns = self._column_kinds(table)
            if not columns:
                continue
            if definitions is None:
                definitions = self._definitions(start, end)
            column, in_cell = -1, False
            append_re = re.compile(r"(?<![\w$.])" + re.escape(variable) + r"\s*\+=")
            for append in append_re.finditer(self._text, start, end):
                if not self._code.contains(append.start()):
                    continue
                position = append.end()
                while position < end:
                    # The last two alternatives match any character, so a token always matches.
                    token = cast("re.Match[str]", token_re.match(self._text, position, end))
                    position = token.end()
                    if token.group("end") is not None:
                        break
                    if token.group("string") is not None:
                        for tag in _PIPE_MARKUP_TAG_RE.finditer(token.group("string")):
                            if tag.group(2).lower() == "r":
                                column, in_cell = -1, False
                            elif tag.group(1):
                                in_cell = False
                            else:
                                column, in_cell = column + 1, True
                        continue
                    kind = columns.get(column) if in_cell and token.group("read") is not None else None
                    if (
                        kind is None
                        or _PIPE_MARKUP_BEFORE_RE.search(
                            self._text[max(append.end(), token.start() - _INDEX_MAX_LENGTH) : token.start()]
                        )
                        is None
                        or _PIPE_MARKUP_AFTER_RE.match(self._text, token.end(), end) is None
                        or not self._code.contains(token.start())
                    ):
                        continue
                    index = linear_index(token.group("expression"), definitions.get)
                    if (
                        index is None
                        or index[1] < _PIPE_ROW_MIN_STRIDE
                        or len(layout.rows) >= _PIPE_ROW_LIMIT
                    ):
                        continue
                    if layout.rows.get(index) != "password":
                        layout.rows[index] = kind

    def _read_tables(self, start: int, end: int, parameter: str, layout: _PipeLayout) -> None:
        """Add the row offsets a row callback writes into a column whose heading names what it holds."""
        call_re = re.compile(_PIPE_TABLE_CALL.format(parameter=re.escape(parameter)))
        tables = {
            (call.group("table"), call.group("callback"))
            for call in call_re.finditer(self._text, start, end)
            if self._code.contains(call.start())
        }
        for table, callback in sorted(tables)[:_PIPE_TABLE_LIMIT]:
            columns = self._column_kinds(table)
            declared = self._named(callback) if columns else None
            if declared is None:
                continue
            body_start, parameters = declared
            for cell in _PIPE_TABLE_CELL_RE.finditer(self._text, body_start, self._end(body_start)):
                kind = columns.get(int(cell.group("column")))
                if (
                    kind is not None
                    and cell.group("array") in parameters
                    and cell.group("base") in parameters
                    and self._code.contains(cell.start())
                ):
                    layout.columns[int(cell.group("offset") or 0)] = kind

    def _column_kinds(self, table: str) -> dict[int, str]:
        """The columns of the table with this id whose heading, in its first row, names a network or a device."""
        if table not in self._headings:
            opening = _table_open(table).search(self._text)
            header = ""
            if opening is not None:
                row_end = _TABLE_ROW_END_RE.search(self._text, opening.end())
                header = self._text[opening.end() : row_end.start() if row_end else len(self._text)]
            kinds: dict[int, str] = {}
            for column, cell in enumerate(_TABLE_CELL_RE.findall(header)):
                heading = _TAG_RE.sub(" ", cell)
                kind = next(
                    (kind for kind, heading_re in _COLUMN_HEADING_RES if heading_re.search(heading)), None
                )
                if kind is not None:
                    kinds[column] = kind
            self._headings[table] = kinds
        return self._headings[table]


# A further literal of a blob: `+` and a string literal, with spaces and line
# breaks around the `+`. In a blob on a `//` line, a `//` may start each
# further line (a commented-out sample continues that way).
_PIPE_BLOB_JOIN_RE = re.compile(r"""[ \t\r\n]*\+[ \t\r\n]*(['"])([^'"]*)\1""")
_PIPE_BLOB_COMMENTED_JOIN_RE = re.compile(
    r"""(?:[ \t\r\n]|^[ \t]*//)*\+(?:[ \t\r\n]|^[ \t]*//)*(['"])([^'"]*)\1""", re.MULTILINE
)
_LINE_COMMENT_START_RE = re.compile(r"[ \t]*//")


def _pipe_blob_literals(text: str, blob: re.Match[str]) -> Iterator[tuple[int, str]]:
    """Yield ``(offset, text)`` for the blob's literal and each literal joined to it by ``+``."""
    yield blob.start("script_value"), blob.group("script_value")
    line_start = text.rfind("\n", 0, blob.start()) + 1
    commented = _LINE_COMMENT_START_RE.match(text, line_start, blob.start()) is not None
    join_re = _PIPE_BLOB_COMMENTED_JOIN_RE if commented else _PIPE_BLOB_JOIN_RE
    position = blob.end()
    while (literal := join_re.match(text, position)) is not None:
        yield literal.start(2), literal.group(2)
        position = literal.end()


def read_pipe_blob(text: str, blob: re.Match[str]) -> list[tuple[str, int]]:
    """Split a pipe-delimited blob into ``(field, offset)`` pairs, its whole chain of literals read.

    ``blob`` is a ``script_variables.pipe_delimited`` assignment match. The
    literals joined to it by ``+`` are joined and split on ``|``; each field
    keeps its surrounding whitespace and the offset in ``text`` where it
    starts. The chain stops before a literal that would join a field across
    two literals (``'ab' + 'cd'``): no one literal could take its placeholder.
    """
    fields: list[tuple[str, int]] = []
    field, field_at = "", blob.start("script_value")
    for index, (at, literal) in enumerate(_pipe_blob_literals(text, blob)):
        parts = literal.split("|")
        if index == 0 or (parts[0] and not field):
            field, field_at = parts[0], at
        elif parts[0]:
            break
        offset = at + len(parts[0]) + 1
        for part in parts[1:]:
            fields.append((field, field_at))
            field, field_at = part, offset
            offset += len(part) + 1
    fields.append((field, field_at))
    return fields


def in_comment(text: str, offset: int, code: ScriptCode) -> bool:
    """Whether ``offset`` lies in a comment: a ``//`` line, an open ``/* … */`` or ``<!-- … -->``.

    It must also lie outside script code, so a ``/*`` inside a string does
    not make the code after it a comment.
    """
    if code.contains(offset):
        return False
    line_start = text.rfind("\n", 0, offset) + 1
    if _LINE_COMMENT_START_RE.match(text, line_start, offset) is not None:
        return True
    return any(
        text.rfind(opener, 0, offset) > text.rfind(closer, 0, offset) for opener, closer in _BLOCK_COMMENTS
    )


_BLOCK_COMMENTS = (("/*", "*/"), ("<!--", "-->"))


def _apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply non-overlapping ``(offset, length, replacement)`` edits to ``text``."""
    pieces: list[str] = []
    written = 0
    for offset, length, replacement in sorted(edits):
        pieces.append(text[written:offset] + replacement)
        written = offset + length
    return "".join(pieces) + text[written:] if pieces else text


def is_pipe_sink_value_sensitive(
    value: str,
    kind: str,
    safe_values: Collection[str],
    allowlist: dict[str, Any],
) -> bool:
    """Check whether the value at a sink-named position is a credential, an answer, a network name or a device name.

    ``allowlist`` is ``load_allowlist()`` for the run, loaded once by the
    caller: a blob holds thousands of values on some pages.

    Keeps an empty value, one already redacted (pass 14's own test included, so
    a ``***…***`` marker another tool wrote is not replaced), a
    ``tagValueList.safe_values`` word or status word (``None``, ``Disabled``),
    and a bare integer — an index, a flag or an interval — unless it is long
    enough to be a numeric passphrase.
    """
    from har_capture.sanitization.heuristics import is_safe_value

    if not value or value.lower() in safe_values:
        return False
    if is_allowlisted(value, allowlist) or _is_redacted_pipe_value(value):
        return False
    if value.isdigit():
        return kind == "password" and len(value) >= _PIPE_SINK_MIN_NUMERIC_PASSWORD
    return not is_safe_value(value)


def iter_pipe_sink_values(
    text: str,
    custom_patterns: str | dict[str, Any] | None = None,
) -> Iterator[tuple[str, str, int]]:
    """Yield ``(kind, value, offset)`` for each sensitive value at a sink-named blob position.

    The blobs are the ``script_variables.pipe_delimited`` variables a pattern
    file names, so without one nothing is yielded. The sanitizer replaces what
    this yields (pass 13b) and ``validate`` reports it, so the two agree.
    """
    if "|" not in text or "function" not in text:
        return
    sensitive = load_sensitive_patterns(custom_patterns)
    variables = compile_script_variables(sensitive, "pipe_delimited")
    if not variables:
        return
    safe_values = {v.lower() for v in sensitive.get("tagValueList", {}).get("safe_values", [])}
    allowlist = load_allowlist(custom_patterns)
    sinks = PipeSinks(text)
    read: set[int] = set()
    for variable_re in variables:
        for blob in variable_re.finditer(text):
            if blob.start("script_value") in read:
                continue  # a blob two variable names both match is read once
            read.add(blob.start("script_value"))
            fields = read_pipe_blob(text, blob)
            kinds = sinks.kinds_at(blob.start(), [raw for raw, _ in fields])
            for index, (raw, at) in enumerate(fields if kinds else ()):
                value = raw.strip()
                kind = kinds.get(index)
                if kind is not None and is_pipe_sink_value_sensitive(value, kind, safe_values, allowlist):
                    yield kind, value, at + raw.index(value)


def redact_pipe_sink_values(
    content: str,
    hasher: Hasher,
    collector: RedactionCollector,
    custom_patterns: str | dict[str, Any] | None = None,
) -> str:
    """Redact the pipe-delimited values the page's own script names a password, an SSID or a device (pass 13b).

    Exposed separately from :func:`sanitize_html` for the reason
    :func:`redact_structural_credentials` is: ``validate`` checks every
    response body, and what it reports a sanitize run must be able to clear.

    Args:
        content: Text to scan (HTML, or a script body)
        hasher: Hasher for placeholder generation
        collector: Redaction collector for counts
        custom_patterns: Optional path to custom patterns file

    Returns:
        The text with each sink-named value replaced by its placeholder
    """
    edits: list[tuple[int, int, str]] = []
    for kind, value, offset in iter_pipe_sink_values(content, custom_patterns):
        collector.record_auto_redaction(PIPE_SINK_CATEGORIES[kind])
        placeholder = hasher.hash_generic(value, PIPE_SINK_PREFIXES[kind])
        # A blob on another page can repeat the value with no sink naming it.
        collector.record_redacted_value(value, placeholder, review_as=_PIPE_SINK_REVIEW_AS.get(kind))
        edits.append((offset, len(value), placeholder))
    return _apply_edits(content, edits)


def _sanitizer_rewrites(pattern_name: str, value: str, preserved_ips: frozenset[str]) -> bool:
    """Check if the sanitizer's pass for a built-in pii.json pattern rewrites a match.

    Args:
        pattern_name: The pii.json pattern that matched
        value: The matched text
        preserved_ips: The gateway addresses the private-IP pass keeps

    Returns:
        False for a match the sanitizer keeps on purpose, True otherwise
    """
    if pattern_name == "mac_address":
        return not is_constant_mac(value)
    if pattern_name == "private_ip":
        return value not in preserved_ips and is_private_ip_in_range(value)
    if pattern_name == "public_ip":
        return is_valid_ip_address(value)
    if pattern_name == "ipv6":
        return is_ipv6_host_address(value)
    if pattern_name.startswith("credit_card_"):
        return luhn_valid(value)
    # An SSN-shaped number is offered for review, never hashed.
    return pattern_name != "ssn"


# The tokens of a JSON document that locate its strings: a string literal
# (escapes included), a bracket, a colon or a comma.
_JSON_TOKEN_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\]:,]')


def _iter_json_literals(content: str) -> Iterator[tuple[str, int, str | None, int]]:
    """Yield every string literal of a JSON document, in document order.

    As ``(decoded, offset, key, depth)``: ``key`` is the member's key when
    the literal is an object member's value, else None, and ``depth`` is the
    nesting depth of the container holding it, the root's members at 0. Only
    for text that parsed as JSON, where every quote outside a literal opens
    one, so one scan finds each literal once — a repeated value at each of
    its offsets, however it is escaped.
    """
    depth = -1
    last_string: str | None = None
    key: str | None = None
    for match in _JSON_TOKEN_RE.finditer(content):
        lexeme = match.group()
        if lexeme[0] == '"':
            decoded = json.loads(lexeme) if "\\" in lexeme else lexeme[1:-1]
            yield decoded, match.start(), key, depth
            last_string, key = decoded, None
        elif lexeme == ":":
            key = last_string
        else:
            key = None
            if lexeme in "{[":
                depth += 1
            elif lexeme in "}]":
                depth -= 1


def _line_numbers(content: str) -> Callable[[int], int]:
    """Map an offset in ``content`` to its 1-based line, by bisecting the newline offsets."""
    newlines = [match.start() for match in re.finditer("\n", content)]
    return lambda offset: bisect.bisect_left(newlines, offset) + 1


def _compiled_pii_patterns(pii: dict[str, Any]) -> list[tuple[str, re.Pattern[str], dict[str, Any]]]:
    """The pii.json patterns as ``(name, regex, definition)``, compiled by ``compile_pattern``.

    The HTML engine's pass 0 compiles custom patterns the same way, so every
    named flag holds in both; an entry that is not a pattern, or whose regex
    does not compile, is skipped.
    """
    compiled = []
    for name, definition in pii.get("patterns", {}).items():
        if isinstance(definition, dict) and "regex" in definition:
            regex = compile_pattern(definition)
            if regex is not None:
                compiled.append((name, regex, definition))
    return compiled


def _match_value(match: re.Match[str], value_group: object) -> str:
    """The group a pattern names as its value; the whole match when the match has no such group or it did not take part."""
    if (
        isinstance(value_group, int)
        and not isinstance(value_group, bool)
        and 0 <= value_group <= match.re.groups
    ) or (isinstance(value_group, str) and value_group in match.re.groupindex):
        value = match.group(value_group)
        if value is not None:
            return value
    return match.group(0)


def _fixture_text_findings(
    text: str,
    patterns: list[tuple[str, re.Pattern[str], dict[str, Any]]],
    allowlist: dict[str, Any],
    preserved_ips: frozenset[str],
    custom_patterns: str | dict[str, Any] | None,
) -> Iterator[tuple[str, str, int]]:
    """Yield ``(pattern, match, offset)`` for each finding ``check_for_pii`` reports in one text.

    ``patterns`` holds only the patterns the text's route runs (see
    ``HTML_ONLY_PATTERNS``).
    """
    # Labeled default credentials in sibling-element label/value pairs. These
    # live as compiled patterns rather than pii.json entries because the pass-0
    # generic replacer substitutes the whole match, which would flatten the
    # label markup this pattern deliberately preserves. Sharing the compiled
    # patterns keeps all three detection paths — sanitizer pass 7c, `validate`,
    # and this CI fixture gate — from drifting apart.
    for sibling_pattern, sibling_name in (
        (SIBLING_PASSWORD_RE, "default_password_label"),
        (SIBLING_SSID_RE, "default_ssid_label"),
        (SSID_ATTRIBUTE_RE, "ssid_attribute"),
    ):
        for match in sibling_pattern.finditer(text):
            # is_structural_value_sensitive() runs is_redacted() over the
            # same loaded allowlist, so no separate allowlist check.
            if is_structural_value_sensitive(match.group(2), custom_patterns):
                yield sibling_name, match.group(2), match.start(2)

    for option_value, option_offset in iter_ssid_option_values(text, custom_patterns):
        yield "ssid_select_option", option_value, option_offset

    # An IPv4-mapped IPv6 address is one address, which the sanitizer hashes
    # whole: its IPv4 tail is not reported again as IPv4.
    ipv6_spans = ipv6_host_spans(text)
    # The labeled passes replace only a literal (labeled_literal): in script
    # code an identifier or expression after the label is not reported.
    code = ScriptCode(text)
    labeled_min_length = {"password_field": 1, "session_token": SESSION_TOKEN_MIN_LENGTH}

    for pattern_name, regex, pattern_def in patterns:
        # The email pattern is the sanitizer's own (pass 11), scanned the same way.
        for match in iter_emails(text) if pattern_name == "email" else regex.finditer(text):
            matched_text = match.group(0)
            value = _match_value(match, pattern_def.get("value_group", 0))
            if pattern_name in labeled_min_length:
                literal = labeled_literal(match, code, labeled_min_length[pattern_name])
                if literal is None:
                    continue
                value = literal
                matched_text = matched_text[: match.start(3) - match.start() + len(literal)]
            # The allowlist judges the value, not the label around it: a
            # sanitized `Serial Number: SERIAL_<hash>` is clean.
            if is_allowlisted(value, allowlist):
                continue
            if pattern_def.get("require_hex_letter") and not re.search(r"[a-f]", matched_text, re.IGNORECASE):
                continue
            # A match the sanitizer's own pass keeps is not reported: it has
            # no remediation. A constant MAC (broadcast, zero), a preserved
            # gateway address, a version string in dotted-quad shape, and an
            # IPv6 candidate that is not a host address (a MAC, a clock time,
            # `::`, `::1`, a block name such as `2000::`), and a dotted quad glued
            # by a dash to a version token (`S1TC-203.4.5.6`) all stay in sanitized output.
            if not _sanitizer_rewrites(pattern_name, matched_text, preserved_ips):
                continue
            if pattern_name in ("private_ip", "public_ip") and (
                any(start <= match.start() < end for start, end in ipv6_spans)
                or is_dash_glued_version(text, match.start())
            ):
                continue
            yield pattern_name, matched_text, match.start()


def check_for_pii(
    content: str,
    filename: str = "",
    custom_patterns: str | dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Check content for potential PII that should be sanitized.

    This function is intended for CI/PR validation to catch unsanitized
    fixtures before they are committed. It reports only what a sanitize run
    clears, reading what the sanitizer reads: a JSON fixture one decoded
    string (value or key) at a time, any other content whole.

    Args:
        content: Text content to check (HTML, JSON, script)
        filename: Optional filename for context in warnings
        custom_patterns: Optional custom patterns (file path or dict)

    Returns:
        List of dicts with 'pattern', 'match', 'line', and 'filename' for each PII found

    Example:
        >>> findings = check_for_pii("MAC: DE:AD:BE:EF:CA:FE")
        >>> findings[0]["pattern"]
        'mac_address'
    """
    pii = load_pii_patterns(custom_patterns)
    # Read as the sanitizer reads a body with no type: JSON by content, `<`
    # opens markup, anything else is text; the HTML engine's own patterns
    # count only where it would run.
    route = route_body("", content)[0]
    patterns = [
        entry
        for entry in _compiled_pii_patterns(pii)
        if route == "html" or entry[0] not in HTML_ONLY_PATTERNS
    ]
    if route == "html":
        # Pass 13's password variables, named by the pattern files.
        patterns.extend(
            ("script_password", regex, {"value_group": "script_value"})
            for regex in compile_script_variables(load_sensitive_patterns(custom_patterns), "password")
        )
    allowlist = load_allowlist(custom_patterns)
    preserved_ips = frozenset(pii.get("preserved_gateway_ips", []))
    line_of = _line_numbers(content)
    findings: list[dict[str, Any]] = []

    def report(pattern: str, value: str, offset: int) -> None:
        findings.append({"pattern": pattern, "match": value, "line": line_of(offset), "filename": filename})

    if route != "json":
        for pattern, value, offset in _fixture_text_findings(
            content, patterns, allowlist, preserved_ips, custom_patterns
        ):
            report(pattern, value, offset)
        return findings

    # A JSON fixture is read one decoded string at a time, each reported on
    # the line its literal starts on. Its fields, down to the depth the
    # sanitizer's key rules reach, are judged as the sanitizer judges them: a
    # value under a credential-named key (the sanitizer's own field names,
    # custom ones included) that is neither empty nor allowlisted, then a
    # serial or MAC under a key naming it (validate's identity predicate). A
    # value the text passes already reported is not reported twice.
    from har_capture.sanitization.har import _field_patterns_scope, is_sensitive_field

    identity_fields: list[tuple[str, str, int]] = []
    with _field_patterns_scope(custom_patterns):
        for text, offset, key, depth in _iter_json_literals(content):
            for pattern, value, _ in _fixture_text_findings(
                text, patterns, allowlist, preserved_ips, custom_patterns
            ):
                report(pattern, value, offset)
            if key is None or depth > JSON_MAX_DEPTH:
                continue
            if is_sensitive_field(key):
                # A fixture is served content: judged as a response's value.
                if text and not is_allowlisted(text, allowlist) and credential_value_action(text) == "redact":
                    identity_fields.append(("credential_field", text, offset))
            elif (category := unredacted_identity(key, text, custom_patterns)) is not None:
                identity_fields.append((category, text, offset))

    reported = {(f["pattern"], f["match"]) for f in findings}
    for category, value, offset in identity_fields:
        if (category, value) not in reported:
            reported.add((category, value))
            report(category, value, offset)
    return findings
