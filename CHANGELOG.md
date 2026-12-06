# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.19.3] - 2026-12-05

### Fixed

- **Fewer Netgear firmware values are offered for review.** With `--patterns network-device`, lease durations
  (`0 days,1 Hours,0 minutes`, `38400 Seconds`), schedule times and days (`01:00a.m.`, `Sat. Sun.`), link states and
  rates (`Link Down`, `100MFULL`), empty-address dashes (`---.---.---.---`) and Netgear firmware text found unchanged on
  different owners' modems (`admin/password`, `USER DEFINED`, `North American`, the DOCSIS clock sample, status
  sentences, Wi-Fi scan samples) are no longer flagged, and with `--heuristics redact` no longer replaced.
- **Review items found only in commented-out script say so.** Most review items on a Netgear capture come from
  commented-out firmware samples. When every copy of a flagged value in the capture sits in a comment, its reason now
  ends with `(only in commented-out script)`, so these can be told apart at a glance. They are still offered.
- **Phone numbers in `tel:` links are redacted.** The number after `tel:` (`<tel:+4915198765432>`, as Technicolor
  CGA6444VF voice pages list it beside the SIP address) becomes `tel:PHONE_<hash>`; it was kept and not flagged.
  `validate` now reports one left in place.
- **Router host-table client names are offered for review.** With `--patterns network-device`, values under `hostname`,
  `HostName`, `host_name`, `alias` and `device_name` (the names LAN devices go by, such as `Galaxy-S-A52`) are flagged
  for review instead of passing through unseen.
- **A serial labeled only by a `data-i18n` key is redacted.** A serial in a table row whose label cell is empty markup
  filled from a language file (`<th data-i18n="atg_serial_number"></th><td>…</td>`, Technicolor CGA2121) is now
  replaced, and `validate` reports one left in place.
- **Version strings joined by a dash are no longer rewritten as addresses.** A version such as `S1TC-203.4.5.6`
  (Technicolor CGA4236 bootloader) is kept as written instead of becoming `S1TC-192.0.2.x`, and `validate` no longer
  reports it. The second address of a range (`10.1.2.3-10.1.2.254`) is still redacted.
- **The unreviewed-values warning is the last line `sanitize` prints.** Without a terminal, the warning that flagged
  values were not reviewed came before the coverage summary, so reading only the end of the output missed it.

## [0.19.2] - 2026-11-27

### Fixed

- **Netgear log rows and DOCSIS measurements are no longer offered for review as credentials.** With
  `--patterns network-device`, the event text of each row on a Netgear `Logs.htm` page
  (`[admin login failure] from source …`, `[DHCP IP: …] to MAC address …`,
  `[UPnP set event: GetTotalBytesSent] from source …`) was flagged as a high-entropy credential, about 20 to 30 times
  per capture, and signal levels (`30.8 dBmV`), symbol rates (`5120 Ksym/sec`) and subcarrier ranges (`1108 ~ 2987`) on
  `DocsisStatus.htm` were flagged too, and with `--heuristics redact` replaced. The addresses in the log rows are still
  redacted.
- **Every line of a pipe-delimited value built across several lines is now checked.** Netgear firmware builds some
  `tagValueList` values as `'…|' + '…|' + …`, one row per line, including commented-out samples on
  `WirelessSettings.htm`, `GuestNetwork.htm` and `AccessControl.htm`. Only the first line was read, so a value there
  could be redacted on that line and kept on the next. The whole value is now read, so the review offers every line's
  values and `--heuristics redact` replaces them all.
- **Netgear WEP keys no longer survive `--patterns network-device`.** The C3700's `GuestNetwork.htm` and
  `WirelessSettings.htm` write WEP keys into fields named `KEY1`…`KEY4` (and `KEY1Hidden`, `KEY1_an`). `sanitize` did
  not read these names as credentials, so a WEP key the owner had set was kept. It is now redacted as `PASS_…`, and
  `validate` reports one left unredacted as an error. The all-zero default (no key set) is kept.

## [0.19.1] - 2026-11-26

### Fixed

- **A device with no login no longer fails the session check.** The pre-flight check stopped every capture of a device
  that serves its pages without a login (`get` exited 1 with "Browser has a live session"; `run_capture_workflow`
  returned with `capture_success` false and no `capture_error`). One unauthenticated GET cannot tell such a device from
  one with a session still open elsewhere, so the check now warns and the capture continues. The CLI prints the warning
  before the browser opens, and the library records it in `result.session`. `skip_session_check` is no longer needed for
  these devices.
- **Netgear password-recovery answers and device names no longer survive `--patterns network-device`.** On a Netgear
  C3700, `SetPassword.htm` kept both password-recovery answers, and `AccessControl.htm` and `AttachedDevices_new.htm`
  kept the names of the owner's devices beside redacted MACs and addresses. They are plain words no heuristic flags, so
  even a review that redacted every flagged item missed them. The page's own script names these fields, and `sanitize`
  now reads it: a value it writes into an `answer1` / `answer2` field becomes `PASS_…`, and a value it writes into a
  table column headed "Device Name" becomes `DEVICE_…` (a column headed "SSID" becomes `WIFI_…`, which also covers guest
  network names on `GuestNetwork.htm`). `validate` reports an unredacted answer as an error and a device name as a
  warning. Netgear's `TableTagValueList` and `TagValueList` blobs are now read like `tagValueList`.
- **Netgear factory words are no longer offered for review.** `ReadyShare`, the default USB share name, was flagged as a
  possible network name, and redacting it rewrote `/img/ReadyShare.gif` in request URLs. The default admin password
  `password`, printed on `BackupSettings_h.htm`, was redacted and then flagged in every place the word appears,
  `type="password"` among them. Both are now kept. A cell holding two redacted addresses (`10.255.0.5<br>2001:db8::1`)
  is no longer offered for review either.

## [0.19.0] - 2026-11-13

### Added

- **`sanitize --preserve-length`.** Each replaced value becomes a stand-in with the same byte length and character
  classes (digits stay digits, letters keep their case, hex stays hex, separators stay), still derived from the salt so
  equal values keep one stand-in. Every response body keeps its byte length, so a capture served back as the device
  matches the unit's `Content-Length`. A private address stays private and a MAC stays locally administered. The file
  records its stand-ins in `log._har_capture.sanitization.stand_ins`, and `validate`, a second `sanitize` run and the
  review read that record, since a stand-in looks like a real value. A stand-in is never a value the capture already
  holds. A body that writes a replaced non-ASCII value JSON-escaped (`\u00e9`) is the one case that still changes
  length.

### Fixed

- **`sanitize` flags a Wi-Fi network name or passphrase it redacted on one page and left readable on another.** A
  Netgear C6250 names its network on `/WirelessSettings.htm`, where the name was replaced, and repeats it in an
  unlabeled list on `/WirelessSettings_h.htm`, where it stayed as captured with nothing offered for review, and
  `validate` called the file clean. Each such value is now offered for review with the number of copies left. It is not
  replaced unasked, since a short name can equal an unrelated word; confirming it writes the placeholder the value
  already has. A run nobody reviews records the undecided value, which `validate` reports.
- **`sanitize` keeps the name of an IPv6 address block.** A Netgear script's comment `//global pool 2000::/3` came out
  as `//global pool 2001:db8::<hash>/3`: the block's first address was replaced as if a device held it. `2000::`,
  `fe80::`, `fc00::`, `fd00::` and `ff00::` are now kept, as `::` and `::1` are. Any other address is replaced as
  before.
- **`sanitize` keeps the spaces around the separator of an `SSID` or `Network Name` label.** `SSID: MyNet` came out as
  `SSID:WIFI_<hash>`; it now comes out as `SSID: WIFI_<hash>`.

## [0.18.0] - 2026-11-12

### Added

- **`sanitize --apply-review REPORT`.** Finishes the review without a terminal. In the report a no-terminal run hands
  over, set each flagged item's `status` to `user` (redact it) or `skipped` (keep it) and pass the report back; the file
  then records the review as completed. A value left undecided fails the run and comes back in the report.
- **`-` for `--report` and `--apply-review`.** `--report -` writes the review report to standard output (messages go to
  standard error) and `--apply-review -` reads the decided report from standard input, so the flagged values it holds
  pass from one run to the next without being written to disk.

### Changed (BREAKING)

- **`sanitize` without a terminal no longer writes `<input>.review.json`.** That report holds every flagged value as
  captured, plus the hashing salt, and it was written beside the capture whether or not anyone asked. A report is now
  written only where `--report` names a file or `-`. A pipeline that read the automatic file passes
  `--report <input>.review.json` to keep it, or `--report -` to read it from standard output.

### Fixed

- **`sanitize` redacts a Netgear gateway's Wi-Fi passphrase and network names without a review.** These pages carry
  their data as one unlabeled `|`-joined string (`tagValueList`), so the passphrase and SSIDs were only offered for
  review and stayed in the file when nobody reviewed it. With `--patterns network-device`, a value the page's own script
  writes into a password or SSID field (`$('#wirelessPassword1').html(tagValues[6])`) is now replaced, and `validate`
  reports one left in a file: a passphrase as an error, a network name as a warning.
- **`sanitize` redacts the neighbouring networks a gateway's Wi-Fi scan pages list.** The hardware addresses were masked
  and the network names beside them were not. A name is now replaced where the page's script reads it from each row into
  an `ssid` variable, or draws it into a table column headed "Network Name" or "SSID".
- **`validate` fails a file whose flagged values nobody decided.** A sanitize run with no terminal, or a review left
  part-way, records that in the file and leaves every flagged value in it; `validate` used to print `Clean`. It now
  reports an error naming the count, until the values are decided: run `sanitize` on the file from a terminal, or use
  `--apply-review`.
- **`sanitize` and `validate` no longer stall on a long unbroken token.** A run of letters, digits, dots and hyphens
  with no `@` in it (a base64url blob, a dotted number list) made the email check rescan the run from every word
  boundary: 78 KB took thirteen seconds. The check now starts from each `@` and reads back from it; which addresses it
  finds is unchanged.
- **`sanitize` no longer rewrites page script after an `ssid` variable.** `var ssid = rows[firstCellIdx + 0];` was read
  as an SSID label and came out as `var ssid=***WIFI*** + 0];`. In script code only a quoted or numeric value after
  `ssid` is replaced now, as for `password`.

## [0.17.1] - 2026-11-09

### Fixed

- **`sanitize` redacts a serial printed after `sno=`.** A device page that builds a registration link such as
  `...?sno=<serial>&madd=...` in a script kept the serial raw while masking the same serial in its labeled cell. `SNo`
  joins `SN` and `S/N` as a serial label, so `sanitize`, `validate` and the PII check all read it.
- **`sanitize` replaces a serial everywhere once it has masked it anywhere.** A serial recognized by label or vendor
  layout is now swept from the rest of the file (query strings, headers, other bodies) from 8 characters up; the sweep
  used to skip any value under 16 characters, which left 15-character serials raw outside their labeled cell.

## [0.17.0] - 2026-11-08

### Added

- **`sanitize --keep-static-addresses` and `validate --keep-static-addresses`.** Leaves MAC and IP addresses alone in
  JavaScript, CSS and plain-text response bodies, so an example address in a help message no longer changes a static
  file the device serves identically to every unit. Off by default; everything else in those bodies is still redacted,
  and JSON, markup, headers, cookies, URLs and POST data are unaffected.
- **`get --login-strategy` and `--login-option`.** Signs in before the browser opens for a device that logs in through a
  page: `form-cookie` (POST a form, keep its cookies) and `query-token-cookie` (GET with `base64(user:password)` in the
  query, the body is the token). Credentials come from `HAR_CAPTURE_USERNAME` and `HAR_CAPTURE_PASSWORD`; the login runs
  outside the browser, so neither they nor the login request enter the HAR. `register_login_strategy()` adds more.
- **The network-device domain now redacts more of what identifies a unit.** A MAC printed as `$` and 12 hex digits and a
  private address printed as `$` and 8 hex digits are replaced in their own layout; a MAC the run replaced is also
  replaced inside a longer hex token and as the tail of a `<word>-<last four digits>` network name; the standard-MIB
  serial objects `docsDevSerialNumber` and `entPhysicalSerialNum` are redacted by OID key.

### Changed

- **`sanitize` keeps a JSON body's layout.** A body with changed values used to be re-serialized unless it matched a
  `json.dumps` layout; now only the changed strings are replaced and every other byte (line breaks, spacing, number
  spellings) is kept.

## [0.16.2] - 2026-11-03

### Fixed

- **`sanitize` no longer leaves a session token raw in a vendor header that echoes a cookie.** A CSRF double-submit
  device sends its cookie value back in a header such as `X-CSRF-TOKEN`. When the header name was not on the sensitive
  list and the token was short, all letters or percent-encoded, the cookie was redacted and the header kept the real
  token. The header now takes the cookie's placeholder, so the header-equals-cookie relationship survives at any token
  length. Standard HTTP headers (`Content-Length`, `Accept-Language`, ...) are never touched.

## [0.16.1] - 2026-10-31

### Changed

- **`sanitize` now redacts a Wi-Fi network name under a JSON SSID key.** A name under `ssid`, `SSID`, `ssid_24g` or
  `guestSSID` used to be offered for review and kept raw until the user redacted it, so a skipped review shipped it. It
  now becomes `WIFI_<hash>` like a labeled SSID on an HTML page. Empty values, switches such as `SSIDEnable: "1"`,
  placeholders and safe values (a band name) are kept.

### Fixed

- **`validate` no longer warns on the factory-default username `user`.** Technicolor CGA firmware ships `user` as its
  fixed login, and every healthy capture of it drew a warning on the username field. `user` joins `admin` as a default
  username that carries no identifying content. A password-named field holding `user` is still an error.

## [0.16.0] - 2026-10-30

### Added

- **`validate` warns when a login was captured without any cookie.** A HAR with a form login (a `POST`, `PUT` or `PATCH`
  body with a password field) but no `Cookie` or `Set-Cookie` header and no `cookies` entries is the shape of a browser
  developer-tools export, which drops them. The new `login_without_cookies` gap tells the user to re-record with
  `har-capture get`. Captures that show a cookie anywhere, captures recorded by the capture window (whose HAR keeps
  every cookie, so a cookieless device is not asked to recapture) and header-auth logins are not affected.

### Fixed

- **The PBKDF2 salt trigger `seeksalthash` is no longer redacted.** A login POST that sends it under a password field
  (Technicolor CGA firmware) came back as `password=FIELD_<hash>`, which hid the handshake from catalog intake.
  `sanitize` now keeps the exact keyword and `validate` does not report it; any other value, `seeksalthash1` included,
  is still redacted.

## [0.15.1] - 2026-10-23

### Changed

- **Driver-mode capture is covered by unit tests.** The session path that hands the page to a driver (no per-navigation
  wait, a driver failure carried back on the result) and the quiet-but-not-yet-settled branch of `settle()` are now
  exercised without a browser. Captures and sanitized output are unchanged.

## [0.15.0] - 2026-10-23

### Added

- **A capture can be scripted: `capture_device_har(..., driver=fn)`.** `fn` receives the Playwright page once capture is
  recording and the capture ends when it returns, so a repeatable end-to-end run (two web servers, a restart, a refused
  login) no longer needs hand-clicking. It goes through the same pipeline as an interactive capture. A driver runs
  headed or headless without a `timeout` (which is rejected with a driver) and needs chromium. If it raises, the capture
  so far is still written and sanitized, and the result carries `success=False`, a credential-free `error` and
  `driver_exception`. `run_capture_workflow` and `run_capture_phase` take the same `driver`.
- **`har_capture.capture.settle(page)`** waits for a page to stop loading, navigating and fetching, which includes the
  0-second meta-refresh pages the in-flight request count cannot see.
- **Dialogs a driver answers are recorded one by one**, with `action` (`accept` or `dismiss`) and `resolved_by="driver"`
  in `_solentlabs.dialogs`. A dialog with no driver listener is dismissed and recorded `auto_dismiss`.

## [0.14.1] - 2026-10-23

### Fixed

- **A login response stored as a cookie is no longer replaced by a token.** When a device (ARRIS SBG7400AC2) keeps its
  base64 JSON login response as a cookie, the cookie value is the whole response body, and the sanitizer turned the body
  into `COOKIE_<hash>`; cable_modem_monitor then rejected the capture as over-sanitized. The body now keeps its keys and
  structure with every string value redacted, and `sanitize` warns for any response body left far smaller than the size
  the capture recorded.

## [0.14.0] - 2026-10-22

### Fixed

- **Short redirect pages are kept in headed Chromium captures.** A reply the page leaves at once (a login success or
  logout `<meta http-equiv="refresh">` stub, the device root) was often lost before Playwright could read it, leaving an
  empty entry. Bodies are now also read while the browser holds the response, and the response is released unchanged.
  Runs with `--username`/`--password`, Firefox and WebKit keep the earlier behavior.
- **`validate` no longer flags the digits of an SNMP OID as a public IP address.** Its address pattern matched any four
  numbers inside a longer dotted number, so a firmware `mib.js` full of OIDs drew dozens of "Potential public IP"
  warnings. A match glued to a longer dotted number is skipped, as in the sanitizer.
- **SNMP OID strings in firmware JavaScript are no longer rewritten as IP addresses.** The IPv4 patterns matched the
  last four numbers of a longer dotted number, so an OID like `1.3.6.1.4.1.4115.1.20.1.1.3.42.1.20` in a device's
  `mib.js` became `1.3.6.1.4.1.4115.1.20.1.1.192.0.2.229`. A match glued to a longer dotted number is now left alone.
- **`validate` no longer points a URL-credential annotation at the wrong request.** `filter_and_compress_har` removed
  bloat entries but left `_sanitized_credentials` indices unchanged, so on a filtered capture the annotation named a
  different request (an unrelated `snmpGet`), producing a false "only one credential submission" warning. The indices
  are now re-pointed at the surviving entries.
- **The packed `arguments` login form is recognised as a credential submission.** ARRIS-style `POST` forms carrying a
  base64 `user:pass` in `arguments` beside an `ar_nonce` now count, so a wrong-password attempt plus the real login no
  longer reads as one submission.
- **Redirect-stub documents no longer draw a "re-record" warning.** A body-less `text/html` response with a
  `Content-Length` of 256 bytes or less is a meta-refresh stub no recording can capture; it is listed on the report but
  not warned about. A response whose `bodySize` is `0` is an empty reply, not a lost body, and does not warn either.
  Larger or unsized body-less pages still warn.
- **`validate`'s summary line accounts for printed completeness gaps.** It still counts PII findings only (gaps never
  change the exit code) but now says how many gaps were printed above it.
- **A meta-refresh or JS-redirect root page no longer aborts capture with a false "live session" error.** The session
  check now follows a redirect-only page (up to 3 same-host hops) and judges the page it lands on, so a device whose
  root is a stub like `<meta http-equiv="Refresh" content="0;url=/cgi-bin/status_cgi">` is no longer counted as serving
  data. Previously the only way past it was `--minimal`.
- **Wi-Fi names, Wi-Fi keys and the unit serial under bare SNMP OID keys are redacted.** With
  `--patterns network-device`, the ARRIS SSID OIDs (`1.3.6.1.4.1.4115.1.20.1.1.3.22.1.2.*`), Wi-Fi passphrase OIDs
  (`…3.26.1.2.*`) and serial-number OID (`…1.1.5.8.0`) in `snmpGet` / `walk` JSON responses are redacted, and
  `har-capture validate` flags them when present. Key-based rules could not see a value keyed only by an OID.
- **A patched response body always comes from its own response.** Eagerly captured bodies were keyed by method, URL and
  status alone, so a login page that POSTs back to its own URL (or a GET answered by a redirect page before login and
  the full page after) could have a later response's body written into an earlier, evicted entry — a successful login
  recorded as "Invalid user name or password". Bodies are now matched by order of occurrence; an entry with no matching
  capture stays empty, and a body whose length disagrees with an uncompressed `Content-Length` is never patched.

### Added

- **Completeness check warns when the device root was never requested.** A capture that starts at a deep link holds no
  landing reply, so the device cannot be identified from it. The warning tells the contributor to re-record starting at
  the bare device address.
- **Completeness check warns when an HTML document response has no stored body.** A 2xx `text/html` response with no
  `content.text` (size `-1` or unstored) cannot be read later; the warning names the pages and asks for a re-record.

## [0.13.3] - 2026-10-17

### Changed

- **Documented which redactions share a placeholder across surfaces.** The sanitization spec now states that field,
  credential, cookie and storage redactions keep one placeholder per raw value across header, body and URL, and that the
  HTML and serial/MAC/IP/email redactions keep their own prefix. The 0.13.2 notes below are narrowed to match. Sanitized
  output is unchanged.

## [0.13.2] - 2026-10-06

### Fixed

- **One raw value keeps one placeholder across header, body and URL.** A token returned in a login response and sent
  back as `Authorization: Bearer <token>` was hashed `FIELD_` in the body and `AUTH_` in the header, so nothing linked
  them. A value redacted as a field, credential, cookie or storage item now keeps the placeholder the first of those
  surfaces gave it. Values redacted by the HTML and serial/MAC/IP/email routes keep their own prefix.

### Changed

- **`validate` warns on captures sanitized by an older release.** A HAR whose recorded sanitizer version predates the
  last release that changed sanitized output gets one warning, `re-sanitize from the raw capture`. Captures that record
  no version are not reported; `--strict` makes the warning fail the run.

## [0.13.1] - 2026-09-30

### Fixed

- **Redacting a labeled password, key or token no longer overwrites JavaScript.** Code after the label —
  `sjclEncryptObj.password = password;`, `password: password.value`, `password: {`, `currentpassword == 0` — was
  replaced with a placeholder, and the punctuation after it went too; on an Arris TG3442S login page that removed the
  key-derivation call the capture was meant to show. In script code only a literal is replaced now: a quoted string, or
  a number, whose `;` stays. A secret in a string, in markup or in a URL is redacted as before, and `.js` files a device
  serves as `text/html` are read as script. Captures already sanitized keep their damage.

## [0.13.0] - 2026-09-16

### Security

- **IPv6 addresses and `10.x.x.x` private addresses in JSON and text bodies are redacted.** Every earlier release left
  them: 960 IPv6 addresses (478 global, 482 EUI-64 link-local, which embed the device MAC) and 197 `10.x.x.x` addresses
  across the cable_modem_monitor fleet. `validate` gains an IPv6 warning.

- **A MAC in a TLS certificate name is redacted.** Every cable modem certificate names the modem by its MAC in
  `_securityDetails.subjectName` (8,391 fleet entries), and no release read that field. The MAC is hashed in its own
  layout and `validate` reports an unredacted one as an error. A self-signed certificate name is offered for review;
  protocol, validity dates and `serverIPAddress` are kept.

- **A serial or MAC under any JSON key naming it is redacted.** HNAP's `StatusSoftwareSerialNum` and a bare-hex
  `CmMacAddress` were left raw because only five exact key names were recognized. A labeled serial (`Serial Number: X`)
  in a JSON string, script or text body is redacted too — `validate` reported it and only the HTML engine removed it.

- **A labeled password or token inside a JavaScript string is redacted.** `password=\"…\"` in a `document.write` string,
  and password inputs, SSID inputs and CSRF meta tags written with escaped quotes, kept the secret; a form field whose
  name is percent-encoded (`user%5Bpass%5D`) was reported by `validate` and kept by sanitize.

- **`validate` checks each cookie and credential on its own.** A placeholder in one cookie
  (`a=COOKIE_…; sid=realsecret99`) or before a credential's tail (`Bearer AUTH_… secret`) no longer clears the whole
  header. A request cookie named like an attribute (`path=s3cr3t`), a nameless cookie beside named ones,
  `Proxy-Authorization` (scheme kept) and `Set-Cookie2` are redacted, and reported when left.

- **A password in a URL's userinfo (`http://user:<password>@host`) is redacted and reported.**

- **The bundled `network-device` pattern file carried a real modem serial number in a comment.** It is replaced with a
  synthetic value.

### Fixed

- **Transport-encoded response bodies are sanitized as the text they carry.** Bodies the recorder stored as base64 —
  SB8200 HTML fragments served as `application/octet-stream` — were wiped to `AUTH_<hash>` when they held a colon and
  passed unscanned when they did not (cable_modem_monitor#213). They are now decoded, sanitized and written back as
  plain text; binary bodies stay as recorded.

- **Bodies whose type says nothing about their text are sanitized.** `octet-stream`, `x-unknown`, form data, SVG,
  `application/javascript`, `text/x-json`, JSON under a `text/html` or `text/plain` type, and POST bodies of any type
  are routed by content. Bodies over 1 MB are no longer skipped by the text path.

- **Capture completeness counts every credential submission.** JSON logins at any depth, `PUT`/`PATCH` logins, URL
  credentials and Basic/Digest `Authorization` headers count; an empty password (HNAP's challenge phase) does not. The
  SB8200 PHP firmware logs in with a JSON `PUT` and was told "No POST requests were captured … Re-record"; it now gets
  the refused-login nudge.

- **`run_capture_workflow(headless=True)` without a timeout no longer hangs forever.** It and `capture_device_har` raise
  `ValueError` before sending anything. `run_capture_workflow` passes `custom_patterns` and `interactive` on to the
  capture, so a workflow capture is sanitized with its domain patterns.

- **A capture whose sanitization fails keeps the raw file.** Exceeding the sanitize size limit or a sanitizer error
  deleted the raw capture and reported success; the capture now fails and names the kept file with the
  `har-capture sanitize` command that finishes it.

- **`har-capture get` without a terminal no longer tries to prompt.** It records `no_tty` and warns with the flagged
  count; `sanitize` does the same and still writes its review report. Choosing "skip" in the review marks every item
  skipped.

- **The interactive review no longer corrupts the HAR when a short value is redacted.** Redacting `1` rewrote every `1`
  in the file (14 fleet captures). The review replaces values inside strings only, never keys or numbers, offers no
  value under three characters, and reaches percent-encoded and JSON-escaped copies.

- **A HAR field of the wrong type no longer crashes sanitize, validate or the completeness check.** An entry that is not
  an object, `request: null` or `headers: null` raises `HarValidationError` naming the field. `har-capture validate`
  reports a file it cannot read (invalid JSON, corrupt gzip, a field of the wrong type) as one error and checks the
  rest.

- **Sanitize and `validate` agree.** `validate` reported values no sanitize run cleared — a MAC glued to an identifier
  (`cm_mac_<MAC>`), `application/soap+xml` passwords, a labeled serial outside HTML — and sanitize now clears each; the
  validator stops reporting firmware names and version strings as serials, and reports a table-cell serial once.

- **Empty credential values are kept.** An empty cookie, form field or `Authorization` header became a placeholder the
  capture never sent (5,323 empty cookies across the fleet).

- **Sanitizing an already-sanitized HAR keeps its `_sanitized_credentials` annotation**, the only record of a URL-token
  login.

- **`har-capture validate` and `sanitize` no longer crash** on a URL `urlparse` rejects, JSON nested past the parser's
  limit, a lone surrogate, or an invalid custom regex.

- **A malformed pattern file warns instead of crashing.** A section, list or entry of the wrong type
  (`"heuristics": null`, a string where a detector pattern object belongs, a non-integer `min_length`) is skipped with a
  warning and the rest of the file applies.

- **Pipe-delimited values (`tagValueList`) keep their spacing.** The pass trimmed every value it rejoined, rewriting 19
  Netgear captures with nothing redacted.

- **Linear time on adversarial markup.** Runs of unclosed `<input>` tags and long word runs made several passes
  quadratic or cubic (40 KB of unclosed password inputs took three minutes).

### Added

- **A sanitized HAR records how its interactive review ended** (`log._har_capture.sanitization.review`: `completed`,
  `skipped`, `cancelled`, `no_tty`, `none_flagged`), so a recipient can tell a reviewed capture from one nobody looked
  at.

- **`check_for_pii` reads JSON credential fields by name** (`credential_field`), with the sanitizer's field names and
  custom `fields` patterns — a plain password under a `password` key passed it.

- **Pattern files can name script variables.** `script_variables.password` and `script_variables.pipe_delimited` list
  the `var NAME = '…'` variables the HTML engine reads.

### Changed (BREAKING)

- **Completeness codes are renamed.** `no_post_requests` → `no_credential_submission`, `single_credential_post` →
  `single_credential_submission`; `CaptureCompletenessReport.credential_post_counts` → `credential_submission_counts`
  (and `credential_post_count` → `credential_submission_count`); `post_count` is removed.

- **Vendor script variables are read only through a pattern file.** Motorola's `CurrentPw…` and Netgear's
  `tagValueList`-style variables are listed in `network-device`'s `script_variables`; output with
  `--patterns network-device` is unchanged, and `--patterns base` no longer reads them. `pii.json`'s `motorola_password`
  is removed; `check_for_pii` reports these as `script_password`.

- **Public API changes.** `validation.MAC_PATTERN` is the shared `MAC_RE` with no capture group;
  `COOKIE_ATTRIBUTES_ONLY`, `is_cookie_attribute_metadata` and `cli.interactive.capture_html_context` are removed;
  `capture_pipe_context` moves to `sanitization.html`; `is_cookie_attributes_only` means valid RFC 6265 attributes only.
  New exports include `check_har_types`, `record_review`, `ReviewOutcome`, `run_auth_probe`,
  `require_timeout_when_headless`, `check_security_details`, `decode_transport_body`, `route_body` and
  `compile_script_variables`.

### Changed

- **MAC placeholders keep the input's layout** (`02-xx-…`, `02xxxxxxxxxx`, `02xx.xxxx.xxxx`); a colon MAC keeps its
  exact placeholder under a fixed salt. Broadcast and zero MACs, and the IPv6 constants `::` and `::1`, are kept.

- **Redaction judges a served value by its shape.** Under a credential-named key, `Yes`/`No` is kept, prose is offered
  for review (1,220 firmware translation strings across the fleet) and anything else is redacted; a credential the
  capture submits is redacted wherever it is served back. A label or placeholder under a serial key
  (`"serialNumber": "-"`) is kept, and labeled serials require a digit (132 fleet false redactions stop).

- **JSON with nothing to redact is written back byte-identical**, and changed JSON keeps its layout where it can.

- **A bare `key` label's value is offered for review** instead of auto-redacted (all 44 fleet matches were JavaScript);
  a Set-Cookie holding only valid attributes (`Secure; HttpOnly`) is kept; `validate` matches sensitive header names
  exactly (`X-Cookie-Consent` is not reported).

## [0.12.6] - 2026-09-12

### Fixed

- **`har-capture <target>` works again with current typer.** The default-command shorthand —
  `har-capture 192.168.100.1 --patterns network-device`, the form cable_modem_monitor's contributor instructions give —
  failed with "No such command" on any install that pulled typer 0.26.0 (2026-05-26) or later. typer began shipping its
  own copy of click, so the "unknown command" error the shorthand relied on catching became a different class. The
  shorthand now decides from the arguments instead, and is tested on typer 0.15.4 through 0.27.
  `har-capture get <target>` was unaffected.

- **The `cli` and `full` extras require typer 0.15.4 or later** (was 0.12), and no longer list click, which har-capture
  does not import. typer 0.15.4 is the first release that caps click below 8.2; older typer accepts any click, and a
  resolver that installs a current click with it gets a CLI that crashes before it starts
  (`TypeError: Secondary flag is not valid for non-boolean flag`). typer 0.12.3 and earlier fail even with click 8.0.
  The old floor promised an install it could not deliver.

## [0.12.5] - 2026-09-12

### Security

- **A URL-token login credential with a marker prefix is now redacted.** Arris SB8200 URL-token firmware logs in with
  `GET …?login_<base64(user:pass)>`. The sanitizer recognized a bare base64 segment and a `key=<base64>` value, but not
  a segment with a marker glued on, so every earlier release left the admin password recoverable from the URL and from
  Playwright's `queryString` array — and `har-capture validate` reported the file clean. The credential is now replaced
  by `AUTH_<hash>` with the `login_` marker kept, so the auth flow still reads the same, and the URL and the array carry
  the same hash. Recognition survives the ways a URL mangles base64: percent-encoding, a raw `+`, stripped padding, and
  the `+`-to-space and padding split that Playwright's query parser applies. One detector now serves the sanitizer, the
  validator and the `_sanitized_credentials` annotation, so they can no longer disagree about which query shapes carry a
  credential. Across the request URLs of 481 real device captures from cable_modem_monitor it matches 14 segments, every
  one a `user:pass` login, and nothing else.

  **If you shared a capture of an SB8200 on URL-token firmware** (or any device whose login URL carries a
  `<word>_<base64>` segment), assume the password in it is exposed: change the device password, and run
  `har-capture sanitize` on the file with this release. The credential is still in the sanitized file, so this removes
  it; confirm the "appears to already be sanitized" prompt to proceed.

- **`Referer`, `Location`, `Content-Location` and the response's `redirectURL` get the same query redaction as the
  request URL.** A credential or a sensitive parameter (`?password=…`) in one request's URL is repeated in the next
  request's `Referer`, and a redirect's `Location` — which the HAR also records as `redirectURL` — can carry one. Those
  copies were cleaned only when a later pass happened to match them — never for a value under 16 characters, or one
  encoded differently from the request URL. Only the query is rewritten; the rest of each URL is left byte-identical.

- **A base64 credential under an identity-style name (`?user=<base64>`) is redacted, not only flagged.** It was offered
  for review as a username while `validate` still reported it as a credential.

- **`har-capture validate` checks the query everywhere the sanitizer now cleans it.** That is the `queryString` array (a
  file cleaned in the URL but not the array was reported clean), the URL inside `Referer` / `Location` /
  `Content-Location`, and `redirectURL`. Query parameter names are judged by the same tiers as form fields: an
  unredacted `?password=…` is an error, an identity name such as `?username=…` a warning (a factory-default `admin` is
  not). A leak recorded in both the URL and the array is reported once.

### Fixed

- **A HAR entry with `"queryString": null` no longer crashes `sanitize`.**

- **Base64 credential recognition is identical on every supported Python.** Python 3.10 accepted a value with excess `=`
  padding as base64 where 3.11+ rejected it, so the same capture could be redacted differently depending on the
  interpreter. Padding must now be canonical everywhere.

## [0.12.4] - 2026-09-12

### Fixed

- **Repeated requests are no longer dropped from the capture.** Before compressing, the capture removed every request
  whose method and URL (plus body, for `POST`/`PUT`/`PATCH`) matched an earlier one, keeping the first unconditionally.
  The response never entered into it, so the half of a repeat that mattered could be the half thrown away: a failed
  `net::ERR_ABORTED` load kept while its successful retry was discarded (the shape of cable_modem_monitor#213), or a
  status page visited before login — the unauthenticated answer device integrations ask contributors to record — kept
  while the same URL's real data page, visited after login, was discarded. Every request now survives, in the order the
  browser made it; only file-type bloat filtering (fonts, images, media, sourcemaps) removes entries. Captures of pages
  that are fetched repeatedly get larger. See ADR-15.

## [0.12.3] - 2026-09-02

### Fixed

- **`Set-Cookie` attributes are no longer redacted as if they were secrets.** The cookie pass split the header value on
  `;` and treated every `k=v` segment as a cookie, so a Technicolor XB8 capture came out as
  `csrfp_token=COOKIE_c77dc3dc; Path=COOKIE_cea17bb1; httponly` — the cookie's scope replaced by a hash. Nothing leaked,
  but information did: a redacted `Path` hides real scoping behavior, and downstream tooling that reasons about cookie
  scope from a capture reads it wrong. RFC 6265 sec. 4.1.1 gives `Set-Cookie` one cookie pair followed by attributes, so
  only the first segment's value is redacted now; `Path`, `Domain`, `Expires`, `Max-Age`, `SameSite`, `Secure`,
  `HttpOnly`, `Partitioned` and `Priority` survive verbatim, matched case-insensitively per sec. 5.2. An unreserved
  `k=v` in the attribute position is still redacted. The request `Cookie` header is unchanged — every segment there is
  cookie data, including one named `path`.

- **Output is written with LF line endings on every platform.** The HAR and report writers opened their files in text
  mode without pinning `newline`, so Python substituted `os.linesep` and a capture taken on Windows came out CRLF
  throughout (11,614 of them in one 2.5 MB `.har`) while the same capture on Linux came out LF. The JSON parses either
  way, but repos that commit sanitized captures as immutable evidence and enforce LF had their pre-commit hooks rewrite
  the file — mutating the evidence. Every writer now pins `newline="\n"`.

## [0.12.2] - 2026-08-23

### Security

- **Default Wi-Fi passwords and SSIDs on the device-label block no longer survive sanitization.** Technicolor gateways
  (XB6/XB7/XB8/XB10) render a "Device Label Information" block on `network_setup.jst` carrying four sticker values in
  plain text. The serial and WPS PIN were redacted; the default Wi-Fi password and the default SSID survived in
  **every** heuristic mode, and `har-capture validate` returned 0 errors on a file containing all four — so the step
  documented as "confirms nothing leaked" blessed a plaintext Wi-Fi credential. A contributor's real Wi-Fi password
  reached a public GitHub issue this way (cable_modem_monitor#194).

  The cause was neither label vocabulary nor value shape: passes 2/2b/2d carry a tag chain that hops
  `</span><span class="value">`, and the password/SSID passes never received it — their value patterns stop dead at `<`.
  New pass 7c matches these by **structural position** instead: the value must occupy its own element. That is what
  separates a sticker value from gateway help text, which shares a text node with its label. Measured across the
  committed fleet captures the rule matches the real credential blocks and nothing else. Also covered: SSIDs rendered
  with no adjacent label at all — in an SSID-named element (`<font class="wifi_ntwrk">`) or as the options of an
  SSID-named `<select>`. See ADR-14.

- **`har-capture validate` now errors on a labeled plaintext password.** Validation had no label-anchored credential
  check at all — its password detection was field-name-based (form params, JSON, XML), which HTML text never reaches.
  The 0.12.1 reconciliation covered vendor serial *tokens* specifically and left this layer divergent. `validate`, the
  sanitizer, and `check_for_pii` now **import one set of compiled patterns**, so the three cannot drift apart again. A
  labeled password is an **error** (exit 1); a Wi-Fi network name is a warning.

- **A stray placeholder no longer suppresses an entire response body's content checks.** `check_content` guarded its
  early return with `is_redacted()`, a single-*value* predicate that matches its allowlist families with `re.search`. A
  run of six or more zeros (`0{6,}` — a separator-less zero MAC, a zeroed counter, a `#000000` in minified CSS) or a
  literal `XXX` / `REDACTED` anywhere in a body made the whole page look already-redacted, skipping every content check
  for that entry — 209 of 750 committed fleet entries were being skipped this way, including a page carrying a plaintext
  default Wi-Fi password that `validate` therefore reported as clean. The guard now uses `is_fully_redacted()`, which
  requires the whole string to be one placeholder token: no whitespace, no markup, no structural punctuation, and a
  match accounting for the entire token rather than merely appearing inside it.

### Fixed

- **Re-sanitizing a capture no longer rewrites or compounds its placeholders.** Every pass that emits a `PREFIX_<hash>`
  placeholder now skips values already recognized as redacted, so running `sanitize` over an already-sanitized capture
  is a byte-level no-op — even under the default random salt. Previously each run re-hashed every placeholder, and
  serials *grew*: pass 2's value pattern excluded `_`, so it matched only the `SERIAL` prefix of its own output and
  prepended a fresh hash each time (`SERIAL_9f8e3528_9f8e3528_60ec920f`), without bound. This makes fixture sweeps over
  sanitized captures produce no spurious diff.

  The format-preserving passes (MAC, IPv4, IPv6, email) deliberately keep their previous behavior and stay
  non-idempotent. Their placeholders are valid-looking values in reserved ranges and cannot be distinguished from real
  ones — `02:aa:bb:cc:dd:ee` is a legitimate locally-administered MAC and `10.255.62.183` a legitimate private address.
  Skipping those to buy cosmetic stability would pass real values through unredacted.

## [0.12.1] - 2026-08-19

### Fixed

- **Vendor-format serials now auto-redact — no review required, in every heuristic mode.** CM2500 process-validation
  round 1 (2026-08-19) ran the contributor instructions verbatim with zero manual interventions: the real modem serial
  shipped unmasked inside `RouterStatus.htm`'s pipe-delimited `tagValueList` blob. The heuristic engine *had* flagged it
  at high confidence, but FLAG mode preserves the raw value in the on-disk artifact until the review completes — a
  skipped review ships the leak. High-confidence `serial_number` detectors (known vendor layouts, e.g. Netgear's 13-char
  format) are now deterministic: a fullmatch on a delimiter-bounded token is auto-redacted in Pass 1, in HTML, XML, and
  plain-text content alike — including large firmware JS files the string-pattern length guard skips (`utility.js`
  carries a `tagValueList` on the CM2500). See ADR-13.

- **`har-capture validate` now catches unlabeled serials — the round-1 leak passed its own confirmation gate.** Every
  serial pattern in validate required a label (`Serial Number:`, `SN:`, table cells); a bare serial inside a delimited
  blob was invisible, so the documented "confirms nothing leaked" step blessed the leak. Validate now applies the same
  high-confidence vendor detectors to the same delimiter-bounded token extraction the sanitizer uses, and reports an
  unredacted match as an **error** (exit 1) — the two tools can no longer disagree on what counts as a serial.

- **`validate` no longer exits 1 on every healthy capture over `loginName: admin`.** Field-name findings are now tiered
  like the sanitizer's own patterns: credential names (password, token, secret, ...) stay errors; identity names
  (username, login, domain, ...) are warnings; and factory-default usernames (`admin`) in identity fields are suppressed
  entirely — a fixed default is not PII, and a gate that is red on every compliant capture trains contributors to ignore
  it. `admin` in a *password*-named field is still an error.

- **`validate` cosmetic noise removed.** jquery's `serialize:`/`serializeArray:` methods are no longer reported as
  potential serial numbers (label patterns now exclude `serialize` and require a digit in the value), and subnet masks
  (`255.255.255.0`), reserved first octets (255.x, 0.x), and version-string shapes (`1.12.4.5`) are no longer reported
  as potential public IPs — the sanitizer deliberately preserves all of these.

- **MAC/IP/email scans no longer skip large text bodies.** The string-pattern perf guard skipped any string over 10,000
  chars, silently exempting real firmware assets (the CM2500's 33 KB `utility.js`) from pattern scanning. The guard now
  sits at 1 MB — far above any real device asset while still bounding regex cost on pathological bodies.

- **Reviewed artifacts no longer report `user_redacted: 0`.** The embedded sanitization metadata is written at the end
  of Pass 1, before any review decision exists; applying user redactions now refreshes the `user_redacted` /
  `user_skipped` counts so the artifact describes itself truthfully (observed on the CM2500 contributor capture).

## [0.12.0] - 2026-08-19

### Fixed

- **The interactive review now regenerates the `.har.gz` it would otherwise leave stale.** The review rewrites the
  `.sanitized.har`, but the compressed copy — written by the capture pipeline before the review ran — kept every value
  the review scrubbed, in exactly the artifact contributors upload. Reproduced on all three reviewed CM2500 captures
  (2026-08-19): the `.gz` retained the real modem serial and an IPv6 the review had masked. After applying user
  redactions, the review re-gzips the reviewed file (the capture flow passes its compressed path explicitly; the
  standalone `sanitize` flow auto-detects an existing `<output>.gz` sibling). A regeneration failure aborts loudly and
  names the stale file. `har-capture validate` backstops the pair: a `.har` whose `.har.gz` sibling diverges in content
  is reported as an **error** — a stale compressed artifact is a live PII-leak vector, not a coverage note.

- **The review no longer re-flags the sanitizer's own replacement values.** Joined lists of placeholder addresses
  (`192.0.2.182, 192.0.2.51`), IPv6 placeholders with `%zone` suffixes, and multi-word placeholder prefixes
  (`SERIAL_NUMBER_…`, `CREDENTIAL_…` from earlier versions) cleared the entropy bar and landed back in the review queue,
  putting already-redacted evidence one misclick from double-hashing. All three shapes are now recognized as safe
  values.

- **DOCSIS status strings `Ready` / `Not Ready` are no longer flagged as credentials.** `Not Ready` has high enough
  character-class entropy to trip the heuristic; masking a channel-status string corrupts parser fixtures. Both are now
  in the built-in safe-value list and the pipe-delimited safe values.

- **Separator-free digit runs are no longer flagged as phone numbers.** The phone pattern matched any bare 10-digit run,
  which flagged the MD5 init constants in device firmware JavaScript (`var a = 1732584193`) 31 times per review on the
  CM2500 captures. A phone match now requires a separator, parentheses, or a leading `+`.

- **User-selected redactions now carry recognized placeholder prefixes.** Pass 2 built its placeholder prefix from the
  raw category name (`CREDENTIAL_`, `SERIAL_NUMBER_`), bypassing the category→prefix map — so an IPv6 flagged by entropy
  landed as `CREDENTIAL_…` and the allowlist did not recognize some user-redacted placeholders as redacted. User
  redactions now route through the same mapping as automatic ones (`CRED_`, `SERIAL_`, `WIFI_`, …), and the allowlist
  covers every emitted prefix.

### Added

- **Known Netgear serial formats are detected at high confidence and pre-selected in review.** The 13-character Netgear
  layout (leading digit, one or two letters, digits, alphanumeric tail — covers the issue-#49 C7000v2 format and the
  CM2500 `7S`-prefix format) now has its own high-confidence detector, so the review pre-checks it instead of leaving it
  an unselected medium-confidence row the operator must notice by hand. The generic uppercase-alphanumeric backstop
  stays at medium.

- **Browser-internal entries are stripped from captures.** `chrome://`, `chrome-extension://`, `devtools://`, and other
  non-http(s) entries are never target-device evidence, and `chrome://fileicon/?path=…` URLs embed local filesystem
  paths (11 such entries polluted a CM2500 capture, leaking Playwright temp-dir paths). They are removed from the raw
  HAR before sanitization, so no downstream artifact keeps them.

- **Browser downloads are saved instead of lost.** Playwright stores downloads in an ephemeral artifacts directory wiped
  when the browser closes — a modem event-log export downloaded during a capture was simply gone. Downloads are now
  saved to `<output-stem>_downloads/` next to the HAR before the context closes, announced in the capture summary with
  an explicit warning that they are raw device output and NOT sanitized, and recorded (filenames only) under
  `log._solentlabs.downloads`.

- **Captures with a login but no refused login now warn.** A new `single_credential_post` completeness warning fires
  when exactly one credential submission (a POST carrying a password-named parameter) is in the file: a deliberately
  refused login is auth evidence that cannot be reconstructed later — on the CM2500, every login outcome is a 302 told
  apart by its `Location` alone. Two or more submissions (the wrong-then-right pattern the capture instructions ask for)
  suppress the warning.

- **A path in the capture target is announced instead of silently dropped.** `har-capture get https://host/page.htm` has
  always captured the device root; the path was discarded with no signal, which cost a wasted capture run. The CLI now
  prints a notice that the path is ignored and the page should be visited inside the browser.

## [0.11.1] - 2026-07-30

### Fixed

- **Secrets in URL path segments no longer survive sanitization.** A token redacted in a response body and in an
  `Authorization` header could still appear verbatim in a URL path — `DELETE /rest/v1/user/3/token/<token>` — because a
  path segment carries no field name for the strict rules to match on. Downstream PII validation did not catch it
  either: an opaque hex string matches no MAC, IP, or serial pattern, so the capture passed a fixture scan while
  carrying a live-shaped credential.

  After every entry is sanitized, `sanitize_har` now sweeps the whole HAR once and replaces any remaining verbatim
  occurrence of an already-redacted value with the placeholder that value was already given. No new detection is
  involved — the value is one the strict rules already redacted, and the sweep only answers whether a textual match
  elsewhere must be the same secret. To qualify, a value must be 16+ characters, drawn from `[A-Za-z0-9._~+/=:-]` with
  no whitespace, contain at least one digit, and not be a known-safe shape. The digit requirement keeps identifiers like
  `GetDeviceInformation` out; the length floor keeps values like `0` or `admin` from being find-replaced across a file.

  A percent-encoded copy of the value is matched too, so a base64-shaped token that had to be escaped to sit in a URL
  path is caught alongside its literal form and receives the same placeholder. Matching is exact and case-sensitive.

  Substitution is one token for one token, so path segment count and URL shape are preserved. Values that do not qualify
  keep the existing behavior and stay flagged for interactive review; values that were propagated are dropped from the
  review queue, since the user's decision could no longer change the output. See
  [`SANITIZATION_SPEC.md`](docs/specs/SANITIZATION_SPEC.md#pass-1b-redacted-value-propagation).

- **Hex-encoded secrets are no longer classified as safe values.** The built-in IPv6 safe-value pattern (`^[0-9a-f:]+$`)
  made its colon optional, so it matched *any* all-hex string. Because the safe-value check is the first gate in
  `analyze_value()`, every session token, MD5, SHA-1 and SHA-256 digest was skipped before reaching the entropy check,
  the domain detectors, or adjacency analysis — the heuristic layer was silently disabled for hex-shaped secrets
  wherever it runs (the pipe-delimited scanner, passes 14–15, and the web-storage `setItem` scanner, pass 0b). The
  pattern now requires at least one colon. Genuine IPv6 in every form — `::1`, `fe80::1`, `2001:db8::`, prefixed and
  CIDR-suffixed — is unaffected, as are colon-bearing channel lists from domain pattern files.

  Captures containing hex tokens in unlabeled positions will now surface more values for interactive review. That is the
  intended posture: the heuristic layer flags shape-matching candidates aggressively and `safe_value_patterns` is where
  reviewed-benign shapes are recorded.

## [0.11.0] - 2026-07-27

### Added

- **Capture-completeness validation reports what a HAR does and does not contain.** A HAR missing the auth exchange
  still looks complete — it parses, the entries are well-formed, the tool reports success — so a full auth config gets
  hand-authored downstream from evidence that was never in the file (cable_modem_monitor #120, Technicolor CGA6444VF:
  five months and six contributor retests). `har-capture get`, `sanitize`, and `validate` now each print a coverage
  summary (requests, methods, POST requests, responses carrying `Set-Cookie`) plus a warning for each gap found:

  - **Recording began mid-session** — a session cookie (`PHPSESSID`, `JSESSIONID`, and similar; matched by name against
    `session_cookies.name_patterns` in `capture.json`) was already present on the *first* request, meaning the browser
    was logged in before recording started and the login exchange is not in the file. Remedy: log out or clear cookies,
    then re-record.
  - **No POST requests captured** — no form or auth submission was recorded at all.

  Running on `validate` is what catches the #120 case: contributor HARs arrive through intake, not through a capture
  this tool performed. It works on already-sanitized files because sanitization redacts cookie *values* but preserves
  cookie *names*, which is all the check reads. `validate` prints the coverage block for a single file and warnings only
  when scanning a directory, so pre-commit output stays quiet.

  The check warns only: it never mutates or rejects a HAR, and completeness gaps are not counted as findings — exit
  codes and `--strict` remain driven by PII findings alone. Available to library callers as
  `har_capture.validation.analyze_har_file(path)` / `analyze_capture_completeness(har)`, and on
  `CaptureResult.completeness`. A custom capture-settings file can extend `session_cookies.name_patterns` with
  device-specific cookie names.

## [0.10.3] - 2026-07-16

### Fixed

- **`pws` form fields are redacted by name, and the same secret gets the same placeholder in both body copies.** Sercomm
  and Hitron firmware authenticate with a form field literally named `pws` (base64-encoded password), which matched none
  of the built-in credential name patterns (`password`, `passwd`, `pwd`) — the value survived sanitization verbatim in
  `postData.params` and the URL-encoded `postData.text` copy, and `validate` (which compiles the same pattern list) did
  not flag the leak. `pws` is now a built-in `auto_redact_pattern`, covering both `sanitize` and `validate`.
  Additionally, `_sanitize_form_urlencoded` now hashes the percent-decoded value, so the `FIELD_*` placeholder in the
  text copy matches the one assigned to the same secret in `params` (percent-encoding previously broke the correlation).
  Reported via a leaked (factory-default) modem password in a sanitized capture attached to cable_modem_monitor #92; the
  Sercomm/Hitron modem catalog was swept and `pws` was the only vendor password-field name not already covered.
- **`psk` and `passphrase` form fields are redacted by name.** WiFi key fields (`wpa_psk`, `wl_wpa_psk`, `pskValue`)
  matched no built-in pattern, and `passphrase` variants behind an underscore or camelCase hump (`wpa_passphrase`,
  `wpaPassphrase`) escaped the `\bpass` word-boundary pattern — a router's wifi-settings save request would leak the
  key. Both are now plain substring patterns, covering `sanitize` and `validate`. Enum metadata fields containing the
  substring (e.g. `psk_type`) are over-redacted by design — the safe direction.
- **Base64-decodable values in login-shaped form POSTs no longer pass silently.** The same leak class with a field name
  nobody has catalogued yet: when a form POST contains at least one credential-named field, any *unrecognized* field
  whose value is base64 decoding to printable text is flagged for review by `sanitize` (MEDIUM confidence, category
  `credential` — flagged, not auto-redacted) and reported as a warning by `validate`. Non-login-shaped forms are not
  affected.
- **`validate` checks the URL-encoded body copy independently of `params`.** Form-urlencoded `postData.text` was
  previously only ever parsed as JSON/XML, so a form body without a `params` array — or a text copy whose redaction
  diverged from `params` — escaped field-name validation entirely. Both copies are now checked, with body findings
  reported at location suffix `(body)`.

## [0.10.2] - 2026-07-07

### Fixed

- **Serial numbers and WPS PINs split across sibling HTML elements are now redacted.** Technicolor .jst firmware
  (XB6/XB7/XB8 family) renders the label and value in separate sibling `<span>` elements with whitespace between the
  tags (`<span class="readonlyLabel">Serial Number:</span>` followed by `<span class="value">`), which the label-based
  patterns in `sanitize_html()` did not match — the tag chain permitted consecutive tags but not whitespace between
  them. All label-based tag chains now tolerate whitespace between tags: the serial inline/table and WPS PIN passes in
  the HTML engine, the `serial_number` / `wps_pin` patterns used by `check_for_pii()`, and the serial detectors in
  `validate_har()`. Redaction now preserves the intermediate markup instead of collapsing it to `label: hash`, so
  sanitized fixtures keep their DOM structure. Reported via an unredacted serial in a contributor capture
  (cable_modem_monitor #101, Technicolor CGM4981COM `hardware.jst`).

## [0.10.1] - 2026-06-18

### Fixed

- **Base64-encoded JSON response bodies are sanitized in place, not collapsed.** Devices that return data as raw
  base64-encoded JSON (e.g. Sercomm DM1000 `setup.cgi?todo=...` endpoints, often with an empty Content-Type) decode to a
  colon-bearing string, which tripped the opaque-credential guard and replaced the entire body with a single
  `AUTH_<hash>` token — destroying field names and JSON shape. `_sanitize_response_content` now runs a decode-first
  discriminator: a body that base64-decodes to a JSON object or array is sanitized value-by-value and re-encoded,
  preserving structure; only genuinely token-shaped values fall through to whole-body redaction. `base64(user:pass)`
  values in unrecognized form/query field names (e.g. `pws`) are now also redacted, mirroring the query-param fallback.

- **Post-capture "Next steps" suggestions include the required `--patterns` flag.** The `get` command's printed
  `sanitize`/`validate` follow-up commands omitted `--patterns` (required since 0.9.0), so copy-pasting them errored.
  They now echo the patterns used for the capture.

## [0.10.0] - 2026-05-30

### Added

- **Cookie origin annotation: `_client_side_cookies` in `log._har_capture`.** After sanitization, `sanitize_har` now
  writes a `_client_side_cookies` list containing the names of any cookies found in request `Cookie` headers that never
  appeared in a `Set-Cookie` response header across the entire capture. Cookie values are never written — only names. An
  empty list means all cookies were server-set. Example output: `"_client_side_cookies": ["credential"]`. This lets
  downstream tooling (e.g. cable_modem_monitor intake pipeline) detect the client-side cookie injection pattern — where
  firmware sets a credential cookie via JavaScript rather than `Set-Cookie` — without requiring contributors to provide
  DevTools data manually.

- **URL credential location annotation: `_sanitized_credentials` in `log._har_capture`.** `sanitize_har` now pre-scans
  the original entries (before sanitization replaces credentials with `AUTH_<hash>` placeholders) and writes a
  `_sanitized_credentials` list recording the entry index and location of any bare `base64(user:pass)` credential found
  in URL query params or structured `queryString` arrays. Example:
  `"_sanitized_credentials": [{"entry_index": 1, "location": "url_query_param"}]`. This allows the intake pipeline to
  identify the auth entry without pattern-matching the placeholder — the `AUTH_<hash>` format contains an underscore
  that falls outside the base64 alphabet, breaking regex-based detection in the sanitized HAR.

### Fixed

- **Server-issued session tokens preserved in `url_token` auth response bodies.** For firmware that authenticates via
  `base64(user:pass)` in the URL query string, the server responds with an opaque session token in the response body
  (not the user's credential). The previous fix redacted any response body that looked like a base64 credential,
  stripping the token and making the HAR unreplayable without manual patching. The sanitizer now checks whether the
  response body echoes the URL credential — `btoa(user)`, `btoa(password)`, or `btoa(user:pass)` — and only redacts on a
  match; opaque server tokens that happen to decode to `x:y` format are preserved. The validator's `check_content` is
  updated symmetrically: entries listed in `_sanitized_credentials` skip the bare base64 body check, since the sanitizer
  already made the preservation decision.

- **`is_base64_credential` now applied to response body content.** The check was called in four places inside request
  URL and query-param sanitization but never in `_sanitize_response_content`. A server that echoes a bare
  `base64(user:pass)` token back in its response body (e.g. a router auth-status page returning `YWRtaW46cGFzcw==`)
  passed through unsanitized. The guard now runs before the mime-type router so the body is redacted regardless of
  `text/plain`, `text/html`, or `application/json` content type. The matching gap in `check_content`
  (`validation/secrets.py`) is also closed: the validator now flags unsanitized HARs containing a bare base64 credential
  as the entire response body, with `severity="error"`.

## [0.9.1] - 2026-05-13

### Changed

- **`Authorization` header redaction now preserves the auth scheme.** Previously the entire header value was collapsed
  to a single opaque tag (`Authorization: AUTH_xxxxxxxx`), stripping the RFC 7235 scheme token (`Basic`, `Bearer`,
  `Digest`, `NTLM`, `Negotiate`, `OAuth`). Downstream consumers had no way to classify the auth mechanism from
  request-side evidence — they had to wait for a `401 + WWW-Authenticate` exchange that often never appeared (e.g., when
  a browser sends cached credentials from request 1). The redactor now recognizes the closed set of RFC-registered
  schemes, preserves the scheme token, and tag-redacts only the credential after the first whitespace
  (`Authorization: Bearer AUTH_xxxxxxxx`). Unknown schemes (or values with no whitespace) fall through to full redaction
  so non-standard leading tokens cannot escape. Concretely this restores the ability of intake pipelines like
  `cable_modem_monitor`'s `analyze_har` to determine the auth strategy from a single authenticated request. Implemented
  as a third header-classification bucket (`headers.scheme_redact` in `sensitive.json`) alongside `full_redact` and
  `cookie_redact`; the bucket is extensible via custom patterns the same way the other two are.

- **Doc-system restructure: CLAUDE.md is now a router, not the source of truth.** Architecture, code-quality, and
  testing principles previously restated in CLAUDE.md were moved to their authoritative homes: `docs/ARCHITECTURE.md`
  gains a Code Organization section (SoC, DRY, no-CLI-dep, additive-only), `docs/CODE_REVIEW.md` is new and houses
  code-quality and test-file standards plus the concrete Quality Gates table, and `docs/RELEASE.md` gains Version
  Numbering (pre-1.0 bump policy + CHANGELOG-section tiebreaker) and Branching and Merging (one PR per release,
  consolidation rules, cherry-pick vs rebase, merge-vs-squash) sections. CLAUDE.md is restructured around
  Claude-behavior content: a Where Things Live routing table, slimmed Core Principles (specs/process only, now 7
  numbered rules), Diagnosis / Decision / Verification / Pre-Push Verification / Irreversible-Operations discipline
  sections, and a new AI Shortcut Audit section catalogueing encoded failure modes from real sessions (pre-1.0
  versioning reflex, opening parallel PRs for the same release, CHANGELOG-for-tests, spec-skipping,
  restating-instead-of-pointing). Motivation: AI-assisted contributors were following stale CLAUDE.md restatements that
  had drifted from authoritative docs (concrete example: CLAUDE.md stated 75% coverage threshold while `pyproject.toml`
  has been at `fail_under = 90` since v0.8.1). New rationale recorded in
  [ADR-11](docs/ARCHITECTURE_DECISIONS.md#adr-11-claudemd-is-a-router-not-a-source-of-truth).

- **CLAUDE.md principle renumbering.** The router restructure renumbered Core Principles from 19 entries (Architecture
  1-7, Specs/Docs 8-10, Code Quality 11-13, Testing 14-16, Process 17-19) down to 7 (Specs/Docs 1-3, Process 4-7).
  Architecture, code-quality, and testing principles moved to their authoritative docs and are no longer numbered in
  CLAUDE.md. Live code/test/script comments that referenced numbered principles were updated to point at the new
  authoritative doc and section instead. Historical CHANGELOG entries (v0.8.x, v0.9.0) retain their original
  principle/rule numbers — they describe state at release time and modifying them would be revisionist.

- **Markdownlint configuration + pre-commit hook added; full doc tree reflowed to 120-char lines.** New
  `.markdownlint.jsonc` / `.markdownlint.json` / `.markdownlint-cli2.jsonc` configs and a `markdownlint-cli2` pre-commit
  hook pinned to `v0.22.1`. The mdformat pre-commit hook now passes `--wrap 120` so prose auto-wraps to 120 chars on
  every commit, and `markdownlint` enforces `MD013` (line-length) at the same 120-char limit. Tables, code blocks, and
  headings remain enforced; tables and code blocks are exempt from MD013 because their content (commands, URLs, regex
  examples) loses meaning if line-wrapped. Every other rule customization considered during this audit was tested
  against the actual doc tree and dropped when it didn't fire — no preemptive disables, no cargo-culted disable
  justifications. The reflow touched 15 markdown files (~2700 diff lines, mechanical). The first lint run surfaced and
  fixed three bare-URL violations (`docs/TAG-PROTECTION.md` line 19, `CONTRIBUTING.md` lines 219 and 227), two
  trailing-colon headings (`docs/TAG-PROTECTION.md` lines 42 and 65), and a missing-H1 in
  `.github/PULL_REQUEST_TEMPLATE.md` — gaps no prior gate had caught. The detect-secrets pragma in
  `docs/specs/VALIDATION_SPEC.md` got separated from its target line during the reflow; the example was rewritten to use
  `"..."` placeholder syntax so it no longer triggers the keyword detector.

- **GitHub issue templates restored, mdformat frontmatter plugin added.** Both `.github/ISSUE_TEMPLATE/bug_report.md`
  and `feature_request.md` had broken YAML frontmatter: the `---` delimiters were collapsed to horizontal-rule
  underscores and the `name:`/`about:`/`labels:` metadata was mashed into `##` headings, so the files did not function
  as GitHub issue templates (no auto-populated title, labels, or assignees on issue creation). The root cause is that
  mdformat treats `---` as horizontal-rule markdown and rewrites it; without the `mdformat-frontmatter` plugin, every
  commit re-damages the templates. Both templates rewritten with correct frontmatter and the plugin added to the
  mdformat pre-commit hook's `additional_dependencies` so the templates stay intact.

- **`release.yml` CHANGELOG-extraction regex fixed.** The "Extract release notes" step used
  `awk '/^## \[VERSION\]/,/^## \[/' CHANGELOG.md` — a single-regex range where the start pattern also matches the end
  pattern, so the range was a single line (the version header itself) and the extracted release notes were empty for
  every release. GitHub Releases for v0.9.0 and prior shipped with installation-boilerplate-only bodies, missing every
  actual `### Changed` / `### Fixed` entry. Fix uses a flag-toggle awk pattern that begins after the version header.
  Verified against the 0.9.1 CHANGELOG content before commit.

- **`scripts/release.py` rule-3 reference corrected.** Print statement at line 514 said
  `CLAUDE.md rule 3: DRY non-negotiable`, but DRY was rule 2 in the old CLAUDE.md numbering — the reference was wrong
  since the audit gate was introduced. As part of the broader cross-reference migration in this release (numbered
  principles → authoritative-doc-and-section pointers), the line now points to
  `docs/ARCHITECTURE.md § Code Organization`.

## [0.9.0] - 2026-05-11

### Changed (BREAKING) in 0.9.0

- **`--patterns` is now required on `get`, `sanitize`, and `validate`.** Running any of these subcommands without
  `--patterns` prints a listing of available choices (`base`, built-in domains like `network-device`, or a custom JSON
  path) and exits with code 2. The previous behavior — silently using only universal PII rules when `--patterns` was
  omitted — was the structural cause behind issues #47 and #49 (contributors didn't know to load the network-device
  domain, so device-specific PII shipped unredacted in HARs submitted to `cable_modem_monitor`). Making the choice
  explicit turns the privacy promise from aspirational into structural. `--patterns base` is reserved as an explicit
  opt-in to core-universal-PII-only for non-device captures. `validate`'s `--patterns` shape changed from a single
  `Path` to a repeatable list to match `get` and `sanitize`. The library API (`sanitize_har_file()`, `sanitize_har()`,
  `validate_har()`) is unchanged — the core remains domain-agnostic and library callers continue to pass
  `custom_patterns=` directly.

  **Migration:**

  ```bash
  # Before
  har-capture get https://router.local
  har-capture sanitize device.har
  har-capture validate device.har

  # After
  har-capture get https://router.local --patterns network-device
  har-capture sanitize device.har --patterns network-device
  har-capture validate device.har --patterns network-device
  # Or for non-device captures:
  har-capture sanitize webapp.har --patterns base
  ```

  See `har-capture patterns` for the full list of choices.

### Fixed in 0.9.0

- **Chromium re-install prompt on every invocation (issue #50)** — `check_browser_installed` previously resolved
  Playwright's chromium binary at a hardcoded Linux-only relative path (`chrome-linux64/chrome`). On Windows and macOS
  that path never matched the actual binary layout (`chrome-win64/chrome.exe`,
  `chrome-mac/Chromium.app/Contents/MacOS/Chromium`, etc.), and the function returned False without consulting the
  dry-run fallback — re-prompting the user to "install" a browser that was already installed. The check now resolves the
  platform-agnostic `<browser>-<revision>/` install directory and confirms it exists and is non-empty. Per-platform
  binary-layout drift between Playwright versions can no longer break the detection. Helper renamed
  `_get_browser_executable` → `_get_browser_install_dir`; the per-platform `_BROWSER_EXECUTABLES` mapping is gone. Tests
  in `test_capture/test_deps.py` updated; coverage of the empty-dir-falls-through-to-dry-run branch added.

### Added in 0.9.0

- **Interactive JavaScript dialogs now surface in headed captures (closes issue #46)** — For interactive browser
  sessions (`headless=False`, `timeout=None`), native `alert` / `confirm` / `prompt` dialogs are allowed to appear in
  the Playwright window instead of being silently auto-dismissed. The resulting HAR records `_solentlabs.dialogs`
  entries with dialog type, message, default value, opened-at timestamp, the user's action (`accept` or `dismiss`), and
  `resolved_by="browser_ui"`. Closes the cable-modem capture-failure mode where Reboot / Reset / Apply buttons (which
  fire `window.confirm()`) were silently dismissed by Playwright and the resulting API call never reached the HAR.
  Implementation uses Playwright's `page.expose_function` as the JS→Python bridge (no polling, no deadlock surface).
  Headed-only by design; headless or timed captures keep Playwright's default auto-dismiss to avoid hanging unattended
  runs.
- **Heuristic detectors for default-device PII (issues #47, #49)** — `network_device.json` now ships a `serial_number`
  detector (Netgear cable-modem format `[0-9][A-Z]{2}[0-9]{4}[A-Z0-9]{6}` plus a broader uppercase-alphanumeric
  backstop) and an extended `wifi_ssid` detector that recognises common default-SSID prefixes (SPSETUP, MOTO, ATTwifi,
  XFINITY, HOMEHUB). Detector order was changed so keyword-based `device_name` runs before shape-based `wifi_ssid`,
  preventing `NETGEAR-C7000` from being miscategorized. New regression test file
  `tests/test_sanitization/test_pii_regressions.py` keys cases on issue numbers so future reports add a fixture row
  rather than a new test.
- **JSON-escape-trap warning at pattern load (issue #51)** — When a custom `--patterns` JSON file contains `\b`
  (intended as a regex word-boundary) instead of `\\b`, JSON's string-escape rules collapse it to ASCII backspace `\x08`
  before the regex compiler sees it. The pattern then compiles silently and matches nothing — a silent PII leak. The
  loader now scans regex strings for `\x08` and `\x0c` at load time and logs a warning identifying the offending key
  path and the likely intended escape. Same hazard, same warning, for `\f` (form-feed). Doesn't reject the pattern — the
  user might genuinely want a backspace match — just makes the silent case loud. Documented in `CUSTOM_PATTERNS.md` with
  a worked example. Two regression tests in `test_patterns/test_loader.py` cover the warn-on-trap and
  no-warn-on-correct-escape paths.
- **WPS-PIN labeled-regex coverage (completes issue #47)** — A new `wps_pin` pattern in `pii.json` plus a dedicated
  scanner pass in `html.py` (Pass 2d) redact 8-digit values whose label is `WPS PIN`, `PIN Code`, `Pairing PIN`, or
  `Default PIN`. The label is what makes 100%-confidence deterministic redaction achievable per CLAUDE.md principle #7:
  pure-digit values can't be flagged heuristically (the universal `^\d+$` safe pattern would have to be relaxed,
  drowning the review UI in counter noise). Format is `PIN_<hash>`. Five regex-layer regression cases added to
  `test_pii_regressions.py`.
- **`docs/RELEASE.md`** — Release flow extracted from `CLAUDE.md` so the entry-point file is dominated by principles
  rather than reference material. CLAUDE.md drops from 218 → 162 lines; principles section goes from ~52% to ~72% of the
  file.

### Changed in 0.9.0

- **`CLAUDE.md` Architecture principle #7: confidence boundary** — Surfaces the regex-vs-heuristic-layer contract at the
  entry point. The principle ("regex layer auto-redacts at 100% confidence, heuristic layer flags for review and can
  tolerate FPs, patterns that cannot guarantee zero FPs belong in `heuristics.detectors`") has existed in
  SANITIZATION_SPEC invariant #11 and ARCHITECTURE's "Confidence boundary" paragraph for weeks. CLAUDE.md now makes it
  discoverable without depth-first reading.
- **CI install profile is a single source of truth** — `scripts/install-ci-deps.sh` is now the one place that defines
  what gets installed for CI parity. Both `scripts/ci-local.sh` (the matrix-parity pre-push hook) and the two jobs in
  `.github/workflows/ci.yml` invoke it instead of hand-maintaining duplicate `pip install` lines. This closes the v0.8.1
  push-regression mode where `ci-local.sh` claimed to "mirror CI" while actually running a different install profile,
  plus the duplication-drift hazard introduced when `ci-local.sh` was first rewritten.
- **`scripts/release.py` waits for in-flight CI** — the CI verification step previously failed immediately if any check
  run was still `in_progress`, forcing a manual retry. It now polls every 20 s for up to 10 min with progress feedback
  before failing, eliminating the stale-read papercut that hit twice during v0.8.1 / v0.8.2.
- **Release-discipline audit gates added to `release.py`** — three reinforcing checks driven by the v0.8.1 → v0.8.3 case
  study, where three releases shipped for what should have been one because Claude made decisions at "should I push?"
  that violated rules just written down (the AI knowing-not-applying flaw). (A) `scan_for_anti_patterns` greps recent
  git log for known anti-pattern signatures (`pre-existing` framing, `--no-verify` / `--no-cov` bypass, deferral words
  like *papercut* / *flake* / *deferred*); BLOCKER findings abort the release unless `--acknowledged "<reason>"` is
  supplied. (B) A diff-grounded checklist prints on every invocation (including `--dry-run`) — five questions tied to
  today's failure modes, each rubber-stampable in isolation but harder to ignore when bundled with commit/file context.
  (E) The unfakeable component: a per-release sign-off phrase (`RELEASE OK X.Y.Z`) the developer must type exactly
  before tag-push proceeds; no `--yes` flag exists because the bypass defeats the purpose. The audit catches today's
  known anti-patterns and produces a stdout artifact for review; it does not pretend to catch failure modes that haven't
  been observed yet.

## [0.8.2] - 2026-05-03

### Fixed in 0.8.2

- **Test-fixture timing flake (`stays_pending` / `never_quiet`)** — `tests/fixtures/test_browser.json` had
  `timeout_s: 0.05` for the two timing-loop test cases that assert `evaluate.call_count >= 2`. The 50ms budget passed in
  CI's clean Linux container but flaked under local CPU pressure (e.g., when `release.py` runs the full 1970-test suite
  back-to-back), failing with `assert 1 >= 2` because the loop only iterated once. Surfaced — and shipped through —
  during the v0.8.1 release; framed as "pre-existing" at the time, which is exactly the deferred-fix pattern v0.8.1's
  own changelog called out for the per-module coverage rot. Bumping to `timeout_s: 0.5` gives 10× headroom; verified
  across three concurrent stress runs.

## [0.8.1] - 2026-05-03

### Fixed in 0.8.1

- **Popup / `window.open` traffic now captured** — Surfaced by CMM #146 against the Arris S33 reboot button: clicking
  reboot opens a confirmation popup whose request stream is the actual reboot command, but har-capture's recorder did
  not subscribe to `context.on("page")`, so the popup's response bodies could be evicted from Chromium's buffer before
  HAR flush, and consumers had no signal that a popup happened. Subscribing to the context-level new-page event (a)
  attaches the same eager-body-capture handler the main page has, closing the response-body eviction window for popup
  traffic, and (b) appends a record to `_solentlabs.popups` (`url`, `opened_at`) so consumers can see *that* a popup
  occurred even when its entries are interleaved with the main page's. Capture-everything: silent popups poison
  downstream analysis. Adds `BrowserSessionResult.popups: list[dict]`. Two integration-test fixtures verify the popup
  URL lands in the HAR entries and the `_solentlabs.popups` list is populated.

### Changed in 0.8.1

- **CLI testability + per-module coverage floors** — Internal restructure of the CLI layer; no user-visible behavior
  change. The project-wide 75% coverage gate had averaged high-coverage core modules against decayed CLI modules
  (`cli/patterns.py` 7%, `cli/capture.py` 38%, `cli/interactive.py` 48%) and silently hidden the rot. v0.8.1 lifts every
  `cli/*` module above 90% and adds `scripts/check_coverage_floors.py`, run from CI, to make per-module decay a build
  failure. Two production-code shape changes earned their place under CLAUDE.md rule 12 ("test overrides are a code
  smell — restructure code, don't paper over with mocks"): (1) `_stdin_is_tty()` helper extracted in `cli/sanitize.py`
  because click's `CliRunner` swaps `sys.stdin` on entry and patching the OS-level `isatty` did not stick — the helper
  gives tests a single stable patch point that all three call sites share; (2) `_resolve_custom_patterns()` extracted
  from the 230-line `capture()` orchestration so the `--patterns` resolution branches are unit-testable without driving
  the full Playwright flow. Defensive exception handlers in `cli/sanitize.py` (lines 251–264, FileNotFoundError /
  PermissionError / PatternLoadError / OSError) are unreachable from the CLI surface — typer rejects bad paths at parse
  time and the pattern loader is lenient — so they remain as a library-consumer safety net rather than chasing
  theatrical coverage. Project total: 86% → 94%. Global `--cov-fail-under` raised from 75 to 90.

## [0.8.0] - 2026-05-01

### Changed in 0.8.0

- **Bare hostnames/IPs now auto-detect HTTP vs HTTPS** — `har-capture <target>` and `check_device_connectivity(target)`
  accept a bare hostname/IP again. When no scheme is provided, a stdlib-only TCP+TLS probe of `:80` and `:443` runs
  first; HTTPS is preferred when its handshake completes. Reverses the 0.6.0 hard rejection of bare hostnames, which
  traded ambiguity for a contributor trap: guessing `http://` on an HTTPS-only device misses the auth challenge that
  lives on `:443`. Explicit schemes still bypass detection entirely — the user has chosen.

### Added in 0.8.0

- **`detect_protocol()` + `ProtocolDetectionResult`** — New stdlib-only protocol detection in
  `har_capture.capture.connectivity`. Probes TCP `:80` and `:443`; if `:443` accepts a TCP connection *and* completes a
  TLS handshake, HTTPS wins. The handshake uses a `SECLEVEL=0` cipher context so it succeeds against legacy modems (TLS
  1.0/1.1, 3DES/RC4) — without that tolerance, we'd false-fail HTTPS and silently capture an HTTP redirect stub instead
  of the auth challenge, the inverse of the CM1200 trap this whole feature exists to close. har-capture does not
  classify or surface the negotiated TLS version (Chromium runs its own TLS stack and har-capture cannot act on the
  classification); the version is logged for diagnostics only. Helpers `_strip_protocol`, `_split_host_port`,
  `_tcp_probe`, `_tls_handshake` are exposed for direct testing. Adapted from `cable_modem_monitor_core/connectivity.py`
  (both projects owned by solentlabs); duplicated rather than shared so har-capture's runtime stays stdlib-only and CMM
  Core does not pull playwright via a shared package. `getaddrinfo` defaults to IPv4 (avoids dual-stack false-fails on
  consumer LAN devices) but bracketed IPv6 literals (`[::1]:8443`) auto-select `AF_INET6` so v6-only targets are not
  silently dropped. Explicit `:port` overrides and case-insensitive scheme prefixes (`HTTPS://...`) are supported.
- **Table-driven `DETECT_PROTOCOL_CASES` test bench** — 12 rows covering HTTP-only, HTTPS-handshake-completes,
  handshake-fails-falls-back-to-HTTP, both-closed, explicit-scheme-skip-half, custom-port, and bracketed IPv6 (HTTP-only
  and HTTPS-with-port). Adding a row adds a test.

### Changed (internal cleanup) in 0.8.0

- **`_parse_target` is now a thin wrapper over `_strip_protocol`** — Eliminates the parallel-helper duplication left
  over from the v0.8.0 port. Public callers (`browser.py`, `workflow.py`) keep the `(host, scheme)` tuple shape; new
  code in `connectivity.py` uses `_strip_protocol` directly. Drops the unused `urllib.parse.urlparse` import.
  Non-http/https schemes (`ftp://`, etc.) are now returned with `scheme=None` since har-capture cannot capture them
  anyway — previously `_parse_target("ftp://x")` returned `("x", "ftp")` and the connectivity check immediately fell
  through to auto-detect, producing the same outcome via a different code path.

## [0.7.1] - 2026-04-24

### Fixed in 0.7.1

- **`custom_patterns` now propagates through `sanitize_entry` to all detection sites** — In 0.7.0 the
  `ContextVar`-scoped override was entered only by `sanitize_post_data` and `sanitize_html`, so three detection sites in
  `_sanitize_request` / `_sanitize_response` that run before either of those — header-value matching
  (`sanitize_header_value`), structured `queryString` params, and URL query params (`_sanitize_url_query_params`) —
  silently ignored `custom_patterns` when callers used the top-level entry points (`sanitize_entry`, `sanitize_har`,
  `sanitize_har_file`). **Security-adjacent**: consumers passing
  `custom_patterns={"headers": {"full_redact": ["x-modem-auth"]}}` to `sanitize_har_file` were getting unredacted auth
  headers in their "sanitized" HAR. Fixed by entering both scopes at `sanitize_entry`, so every detection site within an
  entry sees the same extension set. Adds a parallel `_HeaderSets` dataclass + `_HEADER_SETS_CTX` ContextVar +
  `_header_sets_scope` / `_resolve_header_sets` resolver + cache so `sanitize_header_value` picks up custom
  `headers.full_redact` / `headers.cookie_redact` entries the same way field detection picks up custom
  `fields.auto_redact_patterns`. Module-global state still never mutated.

## [0.7.0] - 2026-04-24

### Added in 0.7.0

- **`include_patterns` in domain pattern files** — Domain JSON files (e.g. `network_device.json`) can declare an
  `include_patterns` list to filter the merged `pii.patterns` set down to only the entries that domain needs. Supports
  exact pattern names (`"mac_address"`) and glob wildcards (`"credit_card_*"`). Prevents false positives such as the
  credit-card regex triggering on cable-modem duration floats. The built-in `network_device.json` ships with an
  `include_patterns` list. See `docs/specs/PATTERN_SPEC.md` for the schema and merge order.
- **`sanitize_post_data(..., custom_patterns=...)` now extends field detection** — The `custom_patterns` kwarg (file
  path or dict matching the `load_sensitive_patterns` schema, e.g. `{"fields": {"auto_redact_patterns": ["pws"]}}`)
  additively extends the auto-redact and flag regex sets for the call across form params,
  `application/x-www-form-urlencoded` bodies, JSON bodies, and XML bodies. Previously the kwarg was accepted but
  field-name detection always used the module-global patterns. The override is plumbed through a `ContextVar`-scoped
  resolver, so it is thread- and asyncio-safe by construction and does not mutate module state. Compiled regex pairs are
  cached per canonical key so repeated calls with the same extension skip the compile. Enables downstream consumers
  (e.g., Cable Modem Monitor) to redact device-specific credential field names without modifying the universal
  `sensitive.json`.

### Fixed in 0.7.0

- **`sanitize_html(..., custom_patterns=...)` now reaches the inline-script field matcher** — The `custom_patterns`
  kwarg previously loaded custom PII and sensitive patterns but the inline `localStorage.setItem` /
  `sessionStorage.setItem` scanner still consulted the module-global field regex, so custom field-name extensions
  silently failed. The HTML body now runs inside the same `ContextVar`-scoped override used by `sanitize_post_data`, so
  calls like `sanitize_html(html, custom_patterns={"fields": {"auto_redact_patterns": ["pws"]}})` correctly redact
  values associated with the extended field names.
- **`load_sensitive_patterns` dict merge for `auto_redact_patterns` / `flag_patterns`** — Passing a custom-patterns dict
  of the current schema (`{"fields": {"auto_redact_patterns": [...]}}`) previously had no effect: only the legacy
  `fields.patterns` key was merged, and the pattern compiler ignored that key when `auto_redact_patterns` was present.
  The merge now extends `auto_redact_patterns`, `flag_patterns`, and the legacy `patterns` list. File-path
  custom-pattern consumers that relied on the silent no-op will start seeing their extensions apply.

## [0.6.1] - 2026-04-08

### Fixed in 0.6.1

- **Missing response body on initial page load** — Playwright's HAR recorder fetches bodies lazily at `context.close()`
  via CDP `Network.getResponseBody`. If a navigation (e.g., form POST) evicts the response from Chrome's buffer before
  the flush, the body is lost — headers and sizes are correct but `content.text` is absent. Added eager body capture via
  `page.on("response")` for text content types and a post-capture `_patch_missing_bodies()` step that fills missing
  bodies from the cache before sanitization.
- **Serial number false positives** — Reduced false positive serial number detections in sanitization. Improved JS
  variable name detection and pipe-delimited pattern testability.

### Removed in 0.6.1

- **No-op route handler** — Removed `context.route("**/*", lambda route: route.continue_())` which enabled the CDP Fetch
  domain unnecessarily, potentially interfering with HAR body capture.

## [0.6.0] - 2026-04-06

### Changed in 0.6.0

- **Decomposed `capture_device_har()`** — The 460-line god function is now a ~60-line orchestrator that delegates to
  four independently testable units: `_resolve_capture_paths()` (pure filesystem), `_run_browser_session()` (Playwright
  lifecycle), `_inject_har_metadata()` (HAR enrichment), `_run_post_capture_pipeline()` (sanitize/compress/cleanup).
  Eliminates `nonlocal` data shuttling via new `BrowserSessionResult` dataclass. Public API signature unchanged.
- **Explicit scheme required** — `har-capture` now requires `http://` or `https://` in the target URL (e.g.,
  `har-capture http://192.168.1.1`). Bare hostnames/IPs are rejected with a helpful error message. This eliminates
  ambiguity and prevents duplicate connectivity probes.
- **Connectivity module hardened** — Extracted `_urlopen_with_ssl()` shared helper, eliminating 3 copies of the urllib +
  SSL context pattern across `check_device_connectivity`, `check_basic_auth`, and `check_session_contamination`.

### Added in 0.6.0

- **Session contamination check** — New `check_session_contamination()` detects live sessions before capture by
  inspecting the unauthenticated response for login-page indicators. Prevents captures that skip the auth flow because
  the device already has a session. Added as Phase 3 in the workflow.
- **Architecture Decisions document** — ADR-1 through ADR-5 covering minimal pre-flight, interactive mode, probe opt-in,
  explicit scheme, and session contamination guard.
- **`CapturePathInfo` dataclass** — Encapsulates resolved output path, sanitized path, temp file path, hostname, and
  target URL.
- **`BrowserSessionResult` dataclass** — Encapsulates all browser-captured state (cookies, localStorage, sessionStorage,
  pre-capture cookie audit).
- **20+ new unit tests** — Tests for extracted functions use zero `@patch` decorators and real temp files. browser.py
  coverage 76% → 85%.

### Fixed in 0.6.0

- **Orphaned temp file on connectivity failure** — `_resolve_capture_paths()` creates the temp file before the
  connectivity check. If connectivity fails, the temp file is now cleaned up before the early return.

## [0.5.1] - 2026-03-30

### Fixed in 0.5.1

- **POST request deduplication** — `filter_and_compress_har()` used `(method, url)` as the dedup key, silently dropping
  POST requests to the same URL with different bodies. Devices that use a single POST endpoint differentiated only by
  body parameters (e.g., `param=1` vs `param=2`) lost all but the first request. The dedup key for POST/PUT/PATCH now
  includes a SHA-256 hash of the request body, preserving distinct requests while still deduplicating identical retries.

## [0.5.0] - 2026-03-29

### Added in 0.5.0

- **Default command** — `har-capture <URL>` now works without typing `get` (e.g., `har-capture 192.168.1.1`). The `get`
  subcommand still works as an explicit alias.
- **Domain-driven pattern extensibility** — heuristic detectors (`CompiledDetector`), safe value patterns, and
  pipe-delimited variable matching are now data-driven via domain pattern files loaded with `--patterns`. See
  [Pattern Spec](docs/specs/PATTERN_SPEC.md).
- **Wait-for-data SPA capture** — JavaScript init script monkey-patches `XMLHttpRequest.send` and `window.fetch` to
  track in-flight requests. Polls for 2 seconds of network quiescence (vs Playwright's 500ms `networkidle`).
  `framenavigated` listener ensures async data completes before page transitions.
- **Test fixture extraction** — large test data moved from inline to `tests/fixtures/*.json`

### Changed in 0.5.0

- **BREAKING**: Interactive review is now always enabled and cannot be disabled. The `--no-interactive` flag has been
  removed from both `get` and `sanitize` commands. In non-TTY environments (CI/CD), flagged values are written to a
  `.review.json` report file instead.
- **BREAKING**: `capture_device_har()` and `run_capture_phase()` now default to `interactive=True` (was `False`). API
  consumers can still pass `interactive=False` explicitly.
- Documentation suite rewritten — architecture doc, 4 specs, use cases, CLI reference all verified against
  implementation (76 findings resolved)

### Fixed in 0.5.0

- 12 HIGH-severity documentation accuracy issues: wrong function signatures, wrong phase ordering, fabricated CLI flags
  (`--timeout`, `--headless`), fabricated pre-commit hook, wrong scanner pass numbering, unimplemented features
  documented as real (`_extends`, `html` domain section)

## [0.4.5] - 2026-03-09

### Fixed in 0.4.5

- **Base64 credential leak in URL query strings** — Sanitizer and validator now detect base64-encoded `user:pass` tokens
  in URL query parameters (both bare tokens like `?YWRtaW46cGFzcw==` and param values like `?token=YWRtaW46cGFzcw==`).
  Handles `parse_qsl` stripping base64 `=` padding by checking raw query segments.
- **Cookie attribute metadata in headers** — Cookie/Set-Cookie headers containing serialized attribute metadata (e.g.,
  `HttpOnly: true, Secure: true`) are now properly redacted instead of passing through unchanged. Also handles cookie
  headers with no `name=value` pairs.
- **Serial number in HTML table cells** — Serial numbers in adjacent `<td>` cells (e.g.,
  `<td>Serial Number</td><td>17V541334700308</td>`) are now detected and redacted by both the sanitizer and validator.
- **Inline `setItem()` web storage scanning** — HTML response bodies containing `localStorage.setItem()` /
  `sessionStorage.setItem()` calls now have their values scanned. Keys matching sensitive field patterns (e.g.,
  `PrivateKey`, `csrf_token`, `api_key`) trigger auto-redaction; remaining values are checked by PII patterns and
  heuristic analysis.
- **Serial numbers in pipe-delimited strings** — Serial numbers with `SN-` / `S/N-` prefixes in `tagValueList` and
  similar pipe-delimited JavaScript variables are now auto-redacted, consistent with serial detection in other contexts.

## [0.4.4] - 2026-03-05

### Changed in 0.4.4

- **CI workflow_dispatch** — Added `workflow_dispatch` trigger to CI workflow for manual recovery when push events are
  missed

### Fixed in 0.4.4

- **mypy no-any-return** — Fixed `apply_user_redactions()` returning `Any` from `json.loads()` instead of typed
  `dict[str, Any]`

### Removed in 0.4.4

- **release.py skip flags** — Removed `--skip-tests` and `--skip-quality` flags from `release.py` to prevent bypassing
  quality gates

## [0.4.3] - 2026-03-05

### Added in 0.4.3

- **Sanitization metadata in HAR** — Every sanitized HAR now embeds a `log._har_capture.sanitization` section recording
  tool version, timestamp, salt mode, heuristic mode, and redaction counts. Does not leak the salt value.
- **Web Storage Snapshot** — After page settles, captures localStorage (via `context.storage_state()`) and
  sessionStorage (via `page.evaluate()`) per origin. Stored in HAR as `log._har_capture.local_storage` and
  `log._har_capture.session_storage` with values sanitized using `STORAGE_` prefix. Catches auth-critical data that
  lives only in web storage (e.g., HNAP PrivateKey in localStorage, SJCL encryption keys in sessionStorage).

### Fixed in 0.4.3

- **`_add_capture_metadata` clobbering** — `_add_capture_metadata()` now merges with existing `_har_capture` metadata
  instead of overwriting it. Previously, `browser_cookies` injected before compression were silently lost.
- **Allowlist missing hash prefixes** — Added `STORAGE_`, `CRED_`, `SENSITIVE_` to `allowlist.json` hash prefixes,
  preventing double-redaction on re-sanitization
- **ci-local.sh bare pytest** — Integration test step now uses `"$PYTHON" -m pytest` consistently

### Changed in 0.4.3

- **Shared SSL context** — Extracted duplicate SSL context creation from `connectivity.py` to use shared
  `make_ssl_context()` from `probes.py`
- **CLI code deduplication** — Extracted `apply_reviewed_redactions()` into `cli/interactive.py`, eliminating ~55 lines
  of identical logic between `capture.py` and `sanitize.py`
- **Debug logging on JSON parse failure** — `_sanitize_json_text()` now logs a debug message when encountering non-JSON
  text instead of silently returning
- **Pre-compiled regex in secrets validation** — `check_post_data()` and `check_json_fields()` now use pre-compiled
  patterns via `_compile_sensitive_fields()` for better performance
- **Removed unused constant** — Deleted `_SSID_NAME_MAX_LENGTH` from `heuristics.py` (never referenced)
- **Module-level import** — Moved `RedactionCollector` from per-call lazy import in `sanitize_html()` to module-level
  `else` branch of `TYPE_CHECKING` block
- **Thread-safety docstring** — `RedactionCollector` now documents that it is not thread-safe
- **IPv6 docstring** — `_parse_target()` now documents IPv6 address support

## [0.4.2] - 2026-03-05

### Fixed in 0.4.2

- **Probe 200-Path Cookies** - `probe_auth_challenge()` now captures `Set-Cookie` and `WWW-Authenticate` headers on 200
  responses (previously only extracted on 401/error paths)

### Added in 0.4.2

- **Browser Cookie Snapshot** - After Playwright navigates and page settles, `context.cookies()` captures all browser
  cookies (including JS-set ones like XSRF_TOKEN) with full properties (domain, path, expires, httpOnly, secure,
  sameSite). Stored in HAR as `log._har_capture.browser_cookies` with values sanitized.

## [0.4.1] - 2026-03-04

### Fixed in 0.4.1

- **HTTPS Auth Probe** - `probe_auth_challenge()` passed `context=` kwarg to `OpenerDirector.open()`, which only
  `urlopen()` accepts. Every HTTPS target silently failed. Fixed by installing the SSL context via `HTTPSHandler` in
  `build_opener()`.
- **PII Test Server Password** - Changed default password from `12345` to `pw` to match documented usage.

### Added in 0.4.1

- **HTTPS Probe Integration Tests** - Real local TLS server tests using `trustme` library, covering auth challenge,
  cookie capture, body preview, redirect suppression, and HEAD support over HTTPS.
- **README Screenshots** - Added "See It In Action" section with sanitization report, flagged values table, and
  interactive redact picker screenshots.

## [0.4.0] - 2026-02-28

### Added in 0.4.0

- **Pre-Capture Diagnostic Probes** - Unauthenticated HTTP and ICMP probes run before the Playwright session
  - Auth challenge probe: captures `WWW-Authenticate` headers and Set-Cookie values
  - HEAD support probe: checks if the target server supports HEAD requests
  - ICMP probe: pings the host and reports latency
  - Results stored as `log._probes` metadata in HAR output
- **Public IP Sanitization** - Detects and redacts public IPv4 addresses (preserves private/loopback/link-local)
- **Serial Number Field Detection** - JSON fields named `serial`, `serial_number`, `serialnumber`, `serialnum`, `sn` are
  now redacted
- **Cookie Object Sanitization** - Structured cookie objects in request/response entries are now sanitized
- **Credential-Like Value Detection** - New heuristic for short passwords (`pass123`, `token42`, `key!2024`)
- **Router/Modem Brand Detection** - Heuristics now flag values containing device brand names (NETGEAR, Linksys, ASUS,
  etc.)
- **PII Test Server** - `scripts/pii_test_server.py` replaces `mock_modem.py` as a standalone PII-laden web server for
  dogfooding sanitization, with mixed sci-fi references from the '70s through '90s (Blade Runner, TRON, Alien, WarGames,
  The Matrix, and more)
- **Browser Auto-Reinstall** - Detects missing browser executable and auto-reinstalls before retry

### Changed in 0.4.0

- **BREAKING**: `--interactive` flag replaced with `--no-interactive` (interactive mode is now the default for both
  `capture` and `sanitize` commands)
- SSID heuristic tightened: broad alphanumeric matching replaced with CamelCase-only pattern to reduce false positives
- Safe value patterns expanded: common words (`premium`, `admin`, `guest`, etc.) and already-redacted values are no
  longer flagged
- Phone number pattern boundary changed from `(?<!\d)` to `(?<!\w)` to prevent matching inside tokens
- `systemInfo`, `wifiInfo`, `networkInfo` now matched by pipe-delimited variable sanitization
- Codecov patch coverage check set to informational (reports but doesn't block)

### Fixed in 0.4.0

- **Security Hardening** - Sanitization coverage improvements across HAR, HTML, and heuristic analysis
- Pre-commit hooks fixed for relocated repository (stale venv paths)
- `ci-local.sh` now uses venv Python directly instead of bare `ruff`/`pytest` commands
- Various ruff and mypy errors resolved (type annotations, import sorting, unused suppressions)

### Migration Guide in 0.4.0

**CLI flag change:**

```bash
# Before (v0.3.x)
har-capture get http://device --interactive

# After (v0.4.0) — interactive is now the default
har-capture get http://device
har-capture get http://device --no-interactive  # to disable
```

## [0.3.3] - 2026-02-06

### Fixed in 0.3.3

- **5-Octet IPv4 Corruption** - Private IP addresses now produce valid 4-octet format instead of invalid 5-octet format
  (e.g., `10.123.45.67` is correctly sanitized to `10.255.x.x` instead of `10.255.x.x.67`)
- **Version String Preservation** - Firmware version strings like `5.7.1.5` are now correctly preserved instead of being
  sanitized as IP addresses. Version strings are not PII and must remain for diagnostics.

## [0.3.2] - 2026-02-06

### Added in 0.3.2

- **HeuristicMode Enum** - Fine-grained control over heuristic behavior with three modes:
  - `DISABLED` (default) - Skip heuristics, only redact known patterns (safe, backward compatible)
  - `FLAG` - Flag suspicious values for manual review (interactive mode)
  - `REDACT` - Auto-redact suspicious values (automated workflows)
- **Custom Patterns from Dict** - `custom_patterns` now accepts dict or file path
  - Enables passing patterns directly from modem.yaml or other configs
  - No need to write temporary files for API integration
- **Category-Aware Hashing** - New `hash_sensitive_value()` method for heuristically-detected values
  - Generates prefixed hashes: `WIFI_xxxxx`, `CRED_xxxxx`, `DEVICE_xxxxx`
  - Preserves correlation while indicating detection category

### Changed in 0.3.2

- **BREAKING**: Replaced `flag_suspicious` boolean with `heuristics: HeuristicMode` parameter
  - Old: `sanitize_har(data, flag_suspicious=True)`
  - New: `sanitize_har(data, heuristics=HeuristicMode.FLAG)`
  - Affects: `sanitize_html()`, `sanitize_har()`, `sanitize_har_file()`, CLI, browser capture
- **Custom Pattern Precedence** - Custom patterns now applied first, preventing generic patterns from overriding them
- **Already-Redacted Protection** - Account ID and heuristic patterns skip already-redacted values (e.g.,
  `MODEM_SN_xxxxx`)

### Fixed in 0.3.2

- **Custom Patterns Not Applied** - Custom patterns were loaded but never applied during sanitization
- **Pattern Re-Redaction** - Account ID pattern no longer re-hashes custom-redacted values
- **Multi-Underscore Prefixes** - Heuristics now correctly skip prefixes with underscores (e.g., `MODEM_SN_`)

### Migration Guide in 0.3.2

**For API Users:**

```python
# Before (v0.3.1)
from har_capture.sanitization.har import sanitize_har_file
sanitize_har_file(path, flag_suspicious=True)

# After (v0.3.2)
from har_capture.sanitization.har import sanitize_har_file
from har_capture.sanitization.report import HeuristicMode

# Interactive mode (manual review)
sanitize_har_file(path, heuristics=HeuristicMode.FLAG)

# Automated mode (auto-redact, may over-redact)
sanitize_har_file(path, heuristics=HeuristicMode.REDACT)

# Safe mode (default, only known patterns)
sanitize_har_file(path, heuristics=HeuristicMode.DISABLED)
# or simply: sanitize_har_file(path)
```

**For cable_modem_monitor Integration:**

```python
# Pass custom patterns as dict
modem_patterns = {
    "patterns": {
        "modem_serial": {
            "regex": r"SN[0-9]{10}",
            "replacement_prefix": "MODEM_SN"
        }
    }
}
sanitize_har_file(
    path,
    heuristics=HeuristicMode.REDACT,
    custom_patterns=modem_patterns  # Dict instead of file path
)
```

## [0.3.1] - 2026-02-04

### Fixed in 0.3.1

- **Interactive Mode Display** - Fixed summary panel not displaying when `keep_raw=False` (default)
  - Now shows version, auto-redacted counts, and file paths at start of review
  - Fixed double screen clearing that was hiding the summary
- **Interactive Mode File Handling** - Keep sanitized HAR file when interactive mode is enabled
  - Previously deleted uncompressed file, causing "Missing sanitization data" error
  - Now preserves file for user review and redaction application
- **Test Linting** - Fixed RUF059 warnings for unused unpacked variables in tests
- **Type Checking** - Re-added necessary type ignore for json.loads return type

### Added in 0.3.1

- **Solent Labs™ Branding** - Added watermark to interactive mode panels
- **Improved Instructions** - Clearer checkbox prompts ("Enter when done", pre-selected items noted)
- **Better UX** - Simplified keybindings (A/N for all/none work now), removed redundant Ctrl+C mention

## [0.3.0] - 2026-02-04

### Added in 0.3.0

- **Interactive Sanitization Mode** - Review and approve edge cases (WiFi SSIDs, device names, credentials) with
  beautiful CLI interface
  - Checkbox selection for flagged values with confidence indicators
  - Context display (surrounding HTML/values) for informed decisions
  - Quick actions (redact all, redact high confidence, skip review)
  - Two-pass workflow: auto-redaction + user review
- **Heuristic Detection** - ML-free detection of suspicious values:
  - SSID-like patterns (WiFi network names)
  - Device name patterns (router hostnames)
  - High-entropy values (potential passwords)
  - Values adjacent to redacted content
- **Sanitization Reports** - Structured reports with:
  - Auto-redaction statistics
  - Flagged values with confidence levels (high/medium/low)
  - User decisions (redacted/skipped)
  - Salt preservation for Pass 2
- **Consolidated Redaction Checking** - Single source of truth in `patterns/redaction.py`
  - Moved hard-coded patterns to `allowlist.json` configuration
  - Custom pattern support with merge logic
  - 99% test coverage with 71 parameterized tests

### Changed in 0.3.0

- **BREAKING**: Removed deprecated `patterns.loader.is_allowlisted()` - Use `patterns.is_allowlisted` instead
- **BREAKING**: Removed deprecated `validation.secrets.REDACTED_PATTERNS` - Now in `allowlist.json`
- Version bump to 0.3.0 (major release with breaking changes)
- Simplified README comparison table for better readability
- All test files now have comprehensive docstrings
- Tests refactored to table-driven style with `@pytest.mark.parametrize`

### Removed in 0.3.0

- Deprecated backward compatibility shims (clean v0.3.0 API)
- `docs/TECH_DEBT.md` (observations now tracked via TODO comments or issues)

### Fixed in 0.3.0

- ReDoS prevention with length checks before regex matching
- Input validation in `apply_user_redactions` with clear error messages
- Exception handling in interactive mode (graceful terminal error recovery)

### Migration Guide in 0.3.0

**Breaking Changes:**

```python
# ❌ No longer works:
from har_capture.patterns.loader import is_allowlisted
from har_capture.validation.secrets import REDACTED_PATTERNS

# ✅ Use instead:
from har_capture.patterns import is_allowlisted
from har_capture.patterns import is_redacted  # Recommended
```

**New Features:**

```bash
# Interactive mode - review edge cases
har-capture sanitize input.har --interactive

# Customize patterns
har-capture sanitize input.har --patterns custom-allowlist.json
```

## [0.2.5] - 2026-02-01

### Changed in 0.2.5

- Browser auto-installs on first `har-capture get` (no prompt, no manual step)

## [0.2.4] - 2026-02-01

### Added in 0.2.4

- Release automation script (`scripts/release.py`) for consistent version bumps

### Security in 0.2.4

- Raw HAR capture now uses temp files; PII is never written to user's directory
- Only sanitized content is saved to user-specified output path

### Changed in 0.2.4

- Extracted `REDACTED` constant and `_redact_value()` helper to reduce code duplication

## [0.2.3] - 2026-01-31

### Changed in 0.2.3

- HAR files are now pretty-printed by default (indent=2) for better readability
- Compressed output size unchanged (whitespace compresses well)

## [0.2.2] - 2026-01-31

### Fixed in 0.2.2

- **Security**: Compressed files now contain sanitized content (was compressing raw file)
- Workflow order: sanitize first, then compress the sanitized file

### Added in 0.2.2

- Version consistency test to prevent `__init__.py` / `pyproject.toml` mismatch
- Documentation clarifying that `get` command sanitizes by default

## [0.2.1] - 2026-01-30

### Fixed in 0.2.1

- Python 3.10 compatibility for version test (use regex instead of tomllib)

## [0.2.0] - 2026-01-30

### Added in 0.2.0

- Correlation-preserving redaction with salted hashes
- Format-preserving replacements (MAC, IP, email stay valid formats)
- Custom pattern support via external JSON files
- `--salt` and `--no-salt` CLI options
- Comprehensive test coverage (84%+)

### Changed in 0.2.0

- Default sanitization now uses random salt per session
- Refactored `CaptureResult` with composition pattern

## [0.1.2] - 2026-01-29

### Added in 0.1.2

- Auto-prompt to install browser on first capture (Y/n with default Yes)
- "Next steps" guidance after capture completes
- New functions: `check_browser_installed()`, `install_browser()`

### Fixed in 0.1.2

- README Quick Start: `--ip` flag → positional argument

## [0.1.1] - 2026-01-29

### Fixed in 0.1.1

- Downloads badge now renders correctly on PyPI (switched to shields.io)

### Added in 0.1.1

- Quick Start section in README for copy-paste installation

## [0.1.0] - 2026-01-29

### Added in 0.1.0

- Initial release extracted from cable_modem_monitor
- `sanitization.html`: HTML sanitization with PII detection
  - MAC address redaction
  - IP address redaction (preserves common gateway IPs)
  - IPv6 address redaction
  - Serial number redaction
  - Password/credential redaction
  - Email address redaction
  - WiFi credential detection in JavaScript variables
- `sanitization.har`: HAR file sanitization
  - Header sanitization (Authorization, Cookie, etc.)
  - POST data sanitization
  - Response content sanitization
  - JSON field sanitization
- `validation.secrets`: PII leak detection for pre-commit validation
- `capture.browser`: Playwright-based browser capture
- CLI commands: `capture`, `sanitize`, `validate`
- Zero dependencies for core sanitization (stdlib only)
- Optional dependencies for capture (playwright), CLI (typer)

[0.1.0]: https://github.com/solentlabs/har-capture/releases/tag/v0.1.0
[0.1.1]: https://github.com/solentlabs/har-capture/compare/v0.1.0...v0.1.1
[0.1.2]: https://github.com/solentlabs/har-capture/compare/v0.1.1...v0.1.2
[0.10.0]: https://github.com/solentlabs/har-capture/compare/v0.9.1...v0.10.0
[0.10.1]: https://github.com/solentlabs/har-capture/compare/v0.10.0...v0.10.1
[0.10.2]: https://github.com/solentlabs/har-capture/compare/v0.10.1...v0.10.2
[0.10.3]: https://github.com/solentlabs/har-capture/compare/v0.10.2...v0.10.3
[0.11.0]: https://github.com/solentlabs/har-capture/compare/v0.10.3...v0.11.0
[0.11.1]: https://github.com/solentlabs/har-capture/compare/v0.11.0...v0.11.1
[0.12.0]: https://github.com/solentlabs/har-capture/compare/v0.11.1...v0.12.0
[0.12.1]: https://github.com/solentlabs/har-capture/compare/v0.12.0...v0.12.1
[0.12.2]: https://github.com/solentlabs/har-capture/compare/v0.12.1...v0.12.2
[0.12.3]: https://github.com/solentlabs/har-capture/compare/v0.12.2...v0.12.3
[0.12.4]: https://github.com/solentlabs/har-capture/compare/v0.12.3...v0.12.4
[0.12.5]: https://github.com/solentlabs/har-capture/compare/v0.12.4...v0.12.5
[0.12.6]: https://github.com/solentlabs/har-capture/compare/v0.12.5...v0.12.6
[0.13.0]: https://github.com/solentlabs/har-capture/compare/v0.12.6...v0.13.0
[0.13.1]: https://github.com/solentlabs/har-capture/compare/v0.13.0...v0.13.1
[0.13.2]: https://github.com/solentlabs/har-capture/compare/v0.13.1...v0.13.2
[0.13.3]: https://github.com/solentlabs/har-capture/compare/v0.13.2...v0.13.3
[0.14.0]: https://github.com/solentlabs/har-capture/compare/v0.13.3...v0.14.0
[0.14.1]: https://github.com/solentlabs/har-capture/compare/v0.14.0...v0.14.1
[0.15.0]: https://github.com/solentlabs/har-capture/compare/v0.14.1...v0.15.0
[0.15.1]: https://github.com/solentlabs/har-capture/compare/v0.15.0...v0.15.1
[0.16.0]: https://github.com/solentlabs/har-capture/compare/v0.15.1...v0.16.0
[0.16.1]: https://github.com/solentlabs/har-capture/compare/v0.16.0...v0.16.1
[0.16.2]: https://github.com/solentlabs/har-capture/compare/v0.16.1...v0.16.2
[0.17.0]: https://github.com/solentlabs/har-capture/compare/v0.16.2...v0.17.0
[0.17.1]: https://github.com/solentlabs/har-capture/compare/v0.17.0...v0.17.1
[0.18.0]: https://github.com/solentlabs/har-capture/compare/v0.17.1...v0.18.0
[0.19.0]: https://github.com/solentlabs/har-capture/compare/v0.18.0...v0.19.0
[0.19.1]: https://github.com/solentlabs/har-capture/compare/v0.19.0...v0.19.1
[0.19.2]: https://github.com/solentlabs/har-capture/compare/v0.19.1...v0.19.2
[0.19.3]: https://github.com/solentlabs/har-capture/compare/v0.19.2...v0.19.3
[0.2.0]: https://github.com/solentlabs/har-capture/compare/v0.1.2...v0.2.0
[0.2.1]: https://github.com/solentlabs/har-capture/compare/v0.2.0...v0.2.1
[0.2.2]: https://github.com/solentlabs/har-capture/compare/v0.2.1...v0.2.2
[0.2.3]: https://github.com/solentlabs/har-capture/compare/v0.2.2...v0.2.3
[0.2.4]: https://github.com/solentlabs/har-capture/compare/v0.2.3...v0.2.4
[0.2.5]: https://github.com/solentlabs/har-capture/compare/v0.2.4...v0.2.5
[0.3.0]: https://github.com/solentlabs/har-capture/compare/v0.2.5...v0.3.0
[0.3.1]: https://github.com/solentlabs/har-capture/compare/v0.3.0...v0.3.1
[0.3.2]: https://github.com/solentlabs/har-capture/compare/v0.3.1...v0.3.2
[0.3.3]: https://github.com/solentlabs/har-capture/compare/v0.3.2...v0.3.3
[0.4.0]: https://github.com/solentlabs/har-capture/compare/v0.3.3...v0.4.0
[0.4.1]: https://github.com/solentlabs/har-capture/compare/v0.4.0...v0.4.1
[0.4.2]: https://github.com/solentlabs/har-capture/compare/v0.4.1...v0.4.2
[0.4.3]: https://github.com/solentlabs/har-capture/compare/v0.4.2...v0.4.3
[0.4.4]: https://github.com/solentlabs/har-capture/compare/v0.4.3...v0.4.4
[0.4.5]: https://github.com/solentlabs/har-capture/compare/v0.4.4...v0.4.5
[0.5.0]: https://github.com/solentlabs/har-capture/compare/v0.4.5...v0.5.0
[0.5.1]: https://github.com/solentlabs/har-capture/compare/v0.5.0...v0.5.1
[0.6.0]: https://github.com/solentlabs/har-capture/compare/v0.5.1...v0.6.0
[0.6.1]: https://github.com/solentlabs/har-capture/compare/v0.6.0...v0.6.1
[0.7.0]: https://github.com/solentlabs/har-capture/compare/v0.6.1...v0.7.0
[0.7.1]: https://github.com/solentlabs/har-capture/compare/v0.7.0...v0.7.1
[0.8.0]: https://github.com/solentlabs/har-capture/compare/v0.7.1...v0.8.0
[0.8.1]: https://github.com/solentlabs/har-capture/compare/v0.8.0...v0.8.1
[0.8.2]: https://github.com/solentlabs/har-capture/compare/v0.8.1...v0.8.2
[0.9.0]: https://github.com/solentlabs/har-capture/compare/v0.8.2...v0.9.0
[0.9.1]: https://github.com/solentlabs/har-capture/compare/v0.9.0...v0.9.1
[unreleased]: https://github.com/solentlabs/har-capture/compare/v0.19.3...HEAD
