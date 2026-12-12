# Security design requirements

ComplyRoll will process sensitive security evidence. Security controls are product requirements,
not deployment documentation to add later.

## Threats

- Malicious or malformed assessment files
- XML entity or resource-exhaustion attacks
- Path traversal through archive contents or evidence references
- Oversized artifacts and decompression bombs
- Formula injection in CSV output
- Untrusted Markdown/HTML evidence
- Evidence tampering or ambiguous provenance
- Exposure of exploit-enabling vulnerability detail
- Credential, PII, customer, or infrastructure leakage
- Unauthorized trust-center access
- Dependency and update-channel compromise
- Automated decisions overstating or understating agency risk

## Input handling

- Treat every imported file and API response as untrusted.
- Bound file size, collection size, nesting depth, and parse time.
- Disable external XML entities and network resolution.
- Never extract an archive member outside a dedicated temporary directory.
- Preserve the source digest before parsing.
- Keep diagnostics separate from report data.
- A parse error cannot become an empty successful assessment. With `--record-failed-imports` it
  becomes a recorded vulnerability instead, never a clean result (ADR 0014).

### Phase 0 enforced bounds

The standard-library ingestion layer currently enforces:

- 32 MiB maximum per artifact, read from regular files only with a bounded read loop (FIFOs and
  devices are refused rather than read to exhaustion)
- 128 levels of JSON nesting and at most 500,000 JSON values
- 128 levels of XML nesting and at most 500,000 XML elements
- UTF-8 JSON (a leading BOM is tolerated) with duplicate keys and non-standard constants such as
  `NaN` rejected
- XML DOCTYPE and ENTITY declarations rejected by the parser's declaration handlers, in any
  encoding expat decodes (UTF-8, UTF-16, and others); external entities are never resolved, and
  expat's own amplification limiter remains as a backstop. Literal `<!DOCTYPE` text inside CDATA or
  comments is ordinary character data and is accepted.
- No archive extraction, XInclude processing, network lookup, or imported-code execution
- For SARIF, at most 50,000 results per run (`max_results_per_run`), 50,000 observations per
  artifact (`max_observations_per_artifact`), and 256 MiB of canonical JSON summed over an
  artifact's observations (`max_observation_bytes_per_artifact`), all `IngestLimits` fields, and at
  most 256 locations per result; exceeding any of them refuses the artifact
- A SARIF observation is capped member by member (512-character identity inputs, 2,048-character
  uris, 512-character titles and scalar metadata values, 4,096-character descriptions, 64 list
  items of 256 characters each, and 64 source identifiers). The caps count characters, not
  bytes, and a character can cost up to four bytes of canonical JSON, so real input can reach
  the ceiling. One folded observation over `MAX_OBSERVATION_JSON_BYTES` (512 KiB of canonical
  JSON) refuses the artifact on the stateless and persisted paths alike, which is why no
  payload the store's `MAX_EVENT_JSON_BYTES` (1 MiB) or `MAX_EVENT_JSON_VALUES` (100,000) would
  refuse is ever built
- For HDF, the same three `IngestLimits` fields apply: `max_results_per_run` bounds one
  profile's controls and one control's results, `max_observations_per_artifact` bounds the
  distinct folded observations, and `max_observation_bytes_per_artifact` bounds their summed
  canonical JSON. A document lists at most 64 profiles (`MAX_PROFILES_PER_DOCUMENT`), which also
  bounds every `parent_profile` chain. An HDF observation takes the same member caps and the same
  512 KiB ceiling as a SARIF one. Exceeding any of them refuses the artifact
- Exactly nine HDF tags are read (`severity`, `severityoverride`, `cci`, `nist`, `gid`, `rid`,
  `stig_id`, `cve`, and `cwe`). Check and fix prose, `code`, `refs`, `source_location`,
  `depends`, `statistics`, and every other tag are never read, so their size costs nothing beyond
  the node bound. A result's `backtrace` is tested for presence and its content is never read
- An HDF `impact` is checked before any arithmetic: an integer outside 0 to 1 is refused before
  `float()` could overflow on it, a float must be finite and within 0 to 1, and a bool is not a
  number. A refused impact is a warning that sets nothing. An integer of more than 4,300 digits
  is refused inside `json.loads` by Python's `int_max_str_digits` limit and fails the artifact
- A bare `.json` file is read as HDF only after its bounded parse has finished, and only when it
  has no `stigs` key, a `profiles` array, and a `platform` object. A bare `.json` document that
  exceeds the depth or node bound is never sniffed, so its failure is attributed to CKLB
- For CycloneDX, at most `max_results_per_run` vulnerabilities per document and 1,024 `affects`
  entries per vulnerability (`MAX_AFFECTS_PER_VULNERABILITY`), both checked before any fold work,
  plus the SARIF observation limits and member caps, with the observation of the subject counted
  toward `max_observations_per_artifact`; a folded package keeps at most 64 installs
  (`MAX_INSTANCES_PER_PACKAGE`). A candidate's fold order is built from one token per carrier, cut
  at 256 characters and followed by a SHA-256 digest of the whole, so memory does not grow with purl
  length times `affects` count. Each distinct bom-ref's carrier facts are built once and shared by
  every `affects` entry that names it, so memory does not grow with components sharing one bom-ref
  times the entries naming it either. Each install's texts are sanitized and capped once per
  document, so CPU does not grow with purl length times the vulnerabilities naming it. The component
  tree is walked with an explicit stack bounded by the parse, never by recursion. Exceeding any
  limit refuses the artifact
- A bare `.json` file is read as CycloneDX only after its bounded parse has finished and the HDF
  sniff has declined it, and only when it has no `stigs` key and `bomFormat` is `CycloneDX`
- For Prowler OCSF, at most `max_results_per_run` records per file, counted after the first
  record passes the format gate, plus the SARIF observation limits and member caps. Records of
  one check on one resource fold, so a file never yields more observations than records.
  Exceeding the record bound, an observation limit (count, per-observation size, or total
  bytes), or an input bound refuses the artifact. Ordinary evidence text over its cap is not a
  refusal: it is cut, kept, and named with `evidence_truncated`. Two members are the
  exceptions: an identity input (the check id or the composed resource id) over its cap is
  refused as `identity_input_invalid`, never cut, and a `time` whose JSON text is over its cap is
  not kept, though `truncated` names it. The byte, depth, and node bounds run first, for every
  format: a file over 32 MiB is refused unread and is never recordable, and one over
  the depth or node bound fails to parse and is recordable as the parse class, even a compliance
  file the format gate would have named. The node bound is the working ceiling: plan by about 2,750
  findings, at the 181 values a record that one real Azure lab run averaged (a mean from one run).
  About 5,500 findings of the fixtures' smaller shape fit. Either way the record bound is a backstop
  (ADR 0021 Decision 9).
  A text member of non-Latin-1 or astral characters near the byte bound costs memory several
  times its size while it is cleaned (about 640 MiB measured for a 31 MB title), a house property
  of the shared sanitizer, bounded by the byte limit
- A Prowler OCSF file is read only under a `.ocsf.json` name, in any letter case, and is never
  sniffed: a bare `.json` file holding a Prowler array is read as CKLB and refused
- SARIF, HDF, CycloneDX, and Prowler OCSF diagnostics are coalesced per code per artifact, and
  each JSON path and detail they carry is sanitized and cut at 512 characters, so one artifact's
  diagnostics stay within about 56,000 characters whatever the input's size
- A lone surrogate code point in any JSON string or object key is refused at parse, for every
  JSON adapter
- For a CISA KEV catalog supplied with `--kev`, 8 MiB maximum (the live feed is about 1.7 MB),
  at most 20,000 entries (the live feed holds about 1,700), and 16 levels of JSON nesting (the
  feed reaches 5), with the standard 500,000-value bound unchanged. The catalog is read through
  the same bounded reader as an artifact and is never fetched: the operator downloads the feed
  from CISA out of band, and ComplyRoll opens no socket for it, bundles no copy, and writes
  nothing about it to the event store
- The catalog is validated field by field before any value is used. Every field is type-checked
  before any regex or parse runs, a JSON `null` in an optional field is refused rather than read
  as absent, all three dates are matched against explicit ASCII patterns before `fromisoformat`
  (which otherwise accepts basic, week, and other non-RFC forms), and every year is held between
  1970 and 9000 so that the next-day due instant and the UTC normalization cannot raise
  `OverflowError` past the CLI's handlers. Any failure refuses the run as `invalid_input` and
  publishes nothing
- Catalog error messages quote only values that have already passed validation, or a `repr` cut
  to 64 characters, so an 8 MiB field cannot become an 8 MiB stderr line. A second `--kev` is
  refused rather than silently applying the last one, and naming the catalog as an output is
  refused as an input overwrite
- For an information resource inventory supplied with `--inventory` (ADR 0015), 8 MiB maximum
  (`MAX_INVENTORY_BYTES`), at most 20,000 resources (`MAX_INVENTORY_RESOURCES`), and 16 levels
  of JSON nesting, with the standard 500,000-value bound unchanged. The inventory is a new
  untrusted input, read through the same bounded reader as an artifact. ComplyRoll never fetches
  it and never writes it to the event store, and a report records its SHA-256, size, and entry
  count, never its bytes. `cases coverage` reads it through the same reader, and each gap record
  it stores carries the clock's resource pair, the entry's `job`, and the inventory's SHA-256,
  never the bytes; `cases changes` reads it the same way, and each change gap record it stores
  carries the obligation's resource pair and the inventory's SHA-256, never the bytes
- For a change file supplied with `--changes` (ADR 0018), 8 MiB maximum (`MAX_CHANGES_BYTES`), at
  most 20,000 changes (`MAX_CHANGES`) and 1,000 resources per change (`MAX_CHANGE_RESOURCES`), and
  16 levels of JSON nesting, with the standard 500,000-value bound unchanged. The change file is
  untrusted input, read through the same bounded reader as an artifact and validated field by field
  before any value is used. Unknown keys are refused at every level, and `rationale` is the one
  field repaired rather than refused, through `diagnostic_text`. ComplyRoll never fetches it and
  never writes it to the event store, and a report or a detection request records its SHA-256,
  size, and change count, never its bytes
- For a reporting log supplied with `--reporting` (ADR 0020), 1 MiB maximum
  (`MAX_REPORTING_BYTES`), at most 10,000 deliveries per rule (`MAX_REPORTING_DELIVERIES`), and
  16 levels of JSON nesting. The log is untrusted input, read through the same bounded reader as
  an artifact, and unknown keys are refused at every level. ComplyRoll never fetches it and never
  writes it to the event store. A report records its name, SHA-256, and size, and each delivery's
  `reference` as the operator wrote it; a reporting lapse recorded by `cases response-gaps`
  carries the log's SHA-256 and neither its name nor a reference
- The inventory is validated field by field before any value is used. Unknown keys are refused at
  every level, and every field is type-checked before any pattern runs. Identity text takes the
  adapters' rule and is refused, never repaired: over 512 characters, or holding a control,
  format, surrogate, or line-separator code point, or blank. So an inventory pair can only name
  what an observation can carry. A resource type may not hold a colon, `name`, `sampleGroup`,
  and `job` must be 1 to 128 printable ASCII characters, and every instant is matched against the
  KEV catalog's ASCII pattern and held between 1970 and 9000 UTC before it is used. That pattern
  is an RFC 3339 subset with an uppercase `T` and either an uppercase `Z` or a numeric offset,
  and fractional seconds are truncated to microseconds, so two instants that differ only beyond
  the sixth fractional digit compare equal, `--as-of` included. A JSON `null`
  in an optional field reads as absent. Any failure refuses the run as `invalid_input` with a
  message that starts "inventory", and publishes nothing
- Inventory error messages quote only values that have passed validation, or a `repr` cut to 64
  characters, and an identifier refused for its length or its code points is described, never
  echoed. A second `--inventory` is refused as `invalid_option` rather than silently applying the
  last one, and naming the inventory as an output is refused as an input overwrite
- Every clock an operator types (`--as-of`, `--from`, `--to`, `--detected-at`) and every instant
  in an evaluations file is read by `parse_rfc3339` with the adapters' clock guard: at most 64
  characters (a longer value is refused without being quoted), a whole-minute UTC offset, the
  spec's 24:00 read as the next midnight on every interpreter and any other hour 24 refused, and
  the years 1970 through 9000 UTC. Anything else is refused as `invalid_input` before anything is
  read, where a year 1 or year 9999 clock used to overflow in the compiler. CKLB and XCCDF clocks
  are read through the same guard: a present clock outside it counts as absent and is named by
  the WARNING `source_timestamp_invalid` at its key, and the next clock key is read
- The evaluations file, the report `validate` reads, the rule source and the schema bundle name
  a duplicate key as a quoted repr cut at 200 characters, so a key cannot forge a line, and refuse
  an integer past the interpreter's digit limit as their own error: `invalid_input` for the
  evaluations file and `report_malformed` for `validate`, where one was `invalid_option` and the
  other a traceback
- An input path that is a symbolic-link loop is refused by the read that meets it, as
  `artifact_read_failed` for an artifact, on every interpreter. The input-overwrite check follows
  links with `os.path.realpath`, which returns a loop's path where 3.11's `Path.resolve` raised
- Every line the `complyroll` and `stigroll` commands print as text that can carry input
  (diagnostics, status and summary lines, and argparse's usage error message) passes through one
  function that spells C0 and C1 control characters, DEL, U+2028
  and U+2029 as escapes (`\n`, `\r`, `\x1b`, `\u2028`), so no argument, file name, stored text or
  message that quotes one can forge a line or drive a terminal through it. A tab is kept, and a
  backslash is not escaped, so the two characters `\n` and an escaped newline print alike. JSON
  output already escapes these characters and is unchanged. A stream that cannot encode a
  character, as under `PYTHONIOENCODING=ascii`, writes it as a backslash escape, and JSON on
  stdout spells it as a JSON `\u` escape, so no output of either command ends a run; `ingest`
  used to exit 1 after its store write had committed. UTF-8 output is byte for byte what it was.
  Documents are not lines and are not covered: Markdown report files, and `stigroll`'s Markdown
  and CSV roll-ups, on stdout as in a file, carry their text as written apart from the Markdown
  table escapes and the CSV formula neutralization below. Help text and the usage block carry no
  input. Treat them as untrusted text

Callers may lower these limits for their environment. Raising them is an explicit caller decision.
Compatibility CSV output neutralizes formula-leading cells, and Markdown table output escapes raw
HTML, delimiters, and embedded line breaks. Markdown link and image syntax is not yet neutralized,
with one exception: the report twins escape the inline punctuation of a `cloud` resource id in the
affected-resources line, the coverage and change tables, and the evidence lists (ADR 0021). A
recorded gap case's Description and the diagnostic messages name the same id in prose, without that
escape, so a link in an id stays live there. Treat rendered reports and roll-ups from untrusted
files accordingly.

<details>
<summary>How the SARIF adapter refuses identity input and degrades evidence</summary>

The SARIF adapter refuses identity and degrades evidence (ADR 0011 Decision 10). An identity
input that carries a control, format, surrogate, or line-separator code point, or that exceeds
its cap, fails the artifact, while titles, messages, tags, and metadata values are sanitized and
truncated with the cut members named. Every uri in a log is text: it is validated, recorded, and
never opened, resolved, or fetched. Message placeholders are expanded by a single-pass pattern
substitution, never by `str.format`, with at most 1,024 placeholders substituted and literal
text read only as far as the 4,096-character budget leaves room for, so a result's cost is
bounded by the caps and not by the size of a template or of the descriptor and run data it shares
with other results, and a result's own lists are cut once however many resources it names.
Placeholders, location links, and CVE, GHSA, and CWE identifiers take ASCII letters and digits
only, so another script's digits, or a letter that only folds to an ASCII one, never become one.
A GHSA id is exactly three groups of four from GitHub's alphabet (`23456789cfghjmpqrvwx`), so a
longer hyphenated chain names no id rather than its first three groups.
A `security-severity` string must be an ASCII decimal, so `0_9` or another script's digits
never set a severity. A clock outside the years 1970 to 9000 UTC is ignored with a warning, and an
integer `security-severity` outside 0 to 10 is invalid, both checked before any arithmetic that
could overflow on them; a region line or column above 2**31 - 1 is absent, so a region's text stays
short. A very large CodeQL log can exceed the 500,000 JSON value bound while staying under 32 MiB;
it fails closed with a message that names the bound, and raising it is the caller's decision.

</details>

<details>
<summary>How the HDF adapter treats identity inputs, evidence and unread paths</summary>

The HDF adapter follows the same rule (ADR 0013 Decision 10). Every control id, every profile
name, and `platform.target_id` is an identity input: over 512 characters, or carrying a control,
format, surrogate, or line-separator code point, it is refused whole and the artifact yields no
observations. Titles, descriptions, tag values, result messages, platform strings, and waiver
and attestation texts are evidence, sanitized and cut at the shared caps with the cut members
named. The adapter opens no path and fetches nothing: `depends` entries, profile `url` values,
and `source_location` paths are never read. A `backtrace` or an `exception` never reaches a
shell or an evaluator; an exception is recorded only as the text of a failure message.

</details>

<details>
<summary>How the CycloneDX adapter treats identity inputs, purls, VEX and URLs</summary>

The CycloneDX adapter follows the same rule (ADR 0016). The tool names, every vulnerability id, and
every composed scope and package resource id are identity inputs: over 512 characters, or carrying a
control, format, surrogate, or line-separator code point, the reading is refused, never repaired; on
an inventory or an empty BOM (K1, K2) that refusal is a format refusal, never a detection failure. A
purl is parsed by a function that never raises; a malformed escape or non-UTF-8 bytes make it a weak
key with a warning, and a decoded `/` can never add a path segment. Case folding is ASCII only, so a
package key does not depend on the interpreter's Unicode database. Neither does an identity check or
evidence sanitizing: every caller of `identity_problem` and `sanitize` (the SARIF, HDF, CycloneDX
and Prowler OCSF adapters, the KEV and inventory readers, and the detection-failure and
duplicate-artifact diagnostics) reads the frozen Unicode 16.0.0 category table in
`adapters/categories.py`, so 3.11, whose database calls U+13439 to U+1343F unassigned, refuses
them as 3.14 does. The CKLB, CKL and XCCDF readers make no identity check. Purls, BOM-Links,
external references, and every other URL in a document are text: nothing is opened, resolved,
or fetched, and no other document is joined. A standalone VEX document is refused, and an
embedded analysis is recorded as metadata that never changes a disposition, so a supplier's
statement cannot close a case, and a judged record never counts toward verifying coverage.
Component names, versions, descriptions, and analysis details are evidence, sanitized and cut at
the shared caps.

</details>

<details>
<summary>How the Prowler OCSF adapter treats identity inputs, unread members and providers</summary>

The Prowler OCSF adapter follows the same rule (ADR 0021). The check id and the composed `cloud`
resource id are identity inputs, checked after surrounding whitespace is stripped: over 512
characters, or carrying a control, format, or line-separator code point, they are ERROR
`identity_input_invalid` and the whole file is withheld, never repaired; a file whose only record
fails this way is a recordable content failure, since nothing passed to withhold. A lone
surrogate never reaches the check, since the bounded parse refuses it first. The id starts with
the kind tag, `acct:` or `acct-name:`, and then the provider, one of three fixed names; the
account, and under the name fallback the region and the resource type, are the escaped segments,
so none of them can forge a path segment, and the uid or name follows last, stripped of
surrounding whitespace and not escaped. Titles,
descriptions, status details, and every metadata value but `time` are evidence, sanitized and cut
at the shared caps with the cut members named; `time` is kept as JSON with every character
outside printable ASCII escaped, or, when that text passes 512 characters, not kept and named as
cut. `unmapped`, `remediation`, and a resource's `data` member
are never read, so Prowler's control mappings, remediation links, and the provider's raw resource
object cost nothing beyond the parse bounds. A provider the adapter does not read is named in its
refusal only after two steps: `quoted` takes the quoted form of a bounded prefix, then
`diagnostic_text` sanitizes and cuts that text. A muted finding keeps its disposition, so a mute
set in Prowler cannot close a case. Nothing is opened, resolved, or fetched.

</details>

<details>
<summary>How a recorded detection failure is sanitized, capped and told apart from scanner output</summary>

A detection process failure (ADR 0014) is built from a reading that already failed, so everything it
records is treated as hostile. The file name and every diagnostic message and location pass
`diagnostic_text` (sanitized, then cut at 512 characters) before they reach the system observation's
metadata, the `failure.recorded` payload, a demoted diagnostic, or the report's `detectionFailures`.
A diagnostic with no location takes the cleaned file name as its location, and an in-file location
the adapter gave, such as `stigs[0].rules`, is kept. The failure class and `failure.codes` are
decided from diagnostic codes in a closed vocabulary and two structured fields on the result, never
from message text, and an ERROR code outside that vocabulary stops the run as it did before, so a
new adapter error cannot be recorded until someone classifies it. No message text, name, or parser
enters the observation's identity. A failed reading contributes at most `FAILURE_DIAGNOSTIC_CAP`
(62) of its diagnostics, ordered by their own content, plus one `failure_diagnostics_truncated`
notice that names the dropped count and the `detection_failure_recorded` notice, so the list is at
most 64 entries however many the reading produced, and the `failure.recorded` contract refuses a
longer one. Every adapter sets its source type from a literal constant, so no input byte can produce
a `complyroll.` source type, and `Observation` refuses that prefix on an artifact observation as
defense in depth. The guarantee is worded for what it delivers: a reader identifies a system record
by `detectedAtSource` `system`, resource type `artifact`, and membership in `detectionFailures`. A
SARIF driver named `complyroll` yields an artifact record with source type `sarif` that none of
those three match, and a test pins it.

</details>

## Evidence integrity

- Use SHA-256 content digests for artifacts.
- Record producer, method version, collection time, and ingest time.
- Preserve append-only material history.
- Make report snapshots reproducible from event and policy snapshots.
- Consider signed manifests after the local evidence bundle format stabilizes.

### Phase 1 local persistence protections

- Event appends use one immediate transaction and an expected stream version. A failed commit
  rolls back and raises `EventStoreBusyError`; the connection is never left inside an open
  transaction.
- The database runs in WAL journal mode with `synchronous=FULL`, so readers do not block commits
  and committed history survives power loss.
- Unique event IDs and stream versions reject accidental replay and lost updates.
- Event payload and metadata JSON are bounded, structurally validated, and serialized canonically.
- `payload_sha256` covers the canonical payload bytes only and is verified on every read. The
  metadata, event type, stream identifier, version, and timestamps are not yet covered by a
  digest; a full-envelope digest with a per-store hash chain is planned for a later schema
  version, and no version through 9 adds it.
- SQLite triggers reject application-level updates and deletes from event history, and opening a
  store verifies that the expected tables, indexes, and triggers are still present. A schema
  object the store never created, such as an added trigger, is not refused; an insert it aborts
  is refused with SQLite's reason, cut at 200 characters, and only a UNIQUE key reads as a
  conflict with committed history.
- Reads verify that global sequences and stream versions are contiguous, so a deleted event is
  reported as an integrity error instead of being skipped.
- Reads apply the append rules to event names, version columns, and the sequence counter, and the
  canonical-JSON checks to both JSON columns. The metadata key rule is applied at append and by
  `store verify`, not on read (ADR 0008). Event IDs, stream identifiers, and event types must be at
  most 500 characters from the allowed set. The stream version and event version must be stored as
  integers of at least 1, and the sequence counter as one integer in one row. Stored JSON must pass
  the checks `append` runs on it (nesting, value count, size, no NaN or infinity, valid Unicode) and
  be the exact canonical text `append` writes, so reindented, padded or reordered JSON and a
  duplicate object member are refused, and JSON past the decoder's own limits is refused like JSON
  that does not parse. Both timestamp columns must be the exact UTC text `append` writes, with six
  fraction digits and a `Z`, so another offset or spelling of an instant is refused. A row edited in
  place to break any of these is refused with `store_integrity` rather than a traceback, and
  `store verify` reports it (`event_name_invalid`, `event_version_invalid`, `payload_not_json`,
  `event_timestamp_invalid`, `sequence_counter_mismatch`). A text column that is not valid UTF-8 is
  refused as `store_integrity`, naming the column and never its text, and `store verify` reports its
  row as `event_text_invalid` and walks on. A schema object the store never created that holds such
  text is refused the same way by every open, and `store verify` reports it as
  `schema_text_invalid`. A schema SQLite cannot load, a malformed trigger included, is refused by
  every command on every SQLite version (ADR 0004, amendment 2026-12-12). A value rewritten to
  another one `append` could have written is not
  detected. Store integrity errors never quote a name outside the grammar: the refusal of the name
  gives the rule it breaks, and a message that identifies its event or stream for another fault,
  such as a version gap or a digest mismatch, gives its length or storage class. A refusal, fault or
  warning message cuts each stored value it quotes at 200 characters and gives the full length: a
  payload value, the value and each unexpected key a contract issue quotes (a list of unexpected
  keys shows its first 10 and counts the rest), its JSON pointer, the keys a `metadata_breaches`
  message lists, a stream identifier a stream-id parse quotes, a provider tracking id, and every
  stored name a store message quotes. Four store messages quote a name the caller passed whole,
  which the name rule holds to 500 characters: the stream id in `EventConcurrencyError` and in a
  stream page's version gap, the projection name in `ProjectionConcurrencyError`, and the event id
  in a refused insert. Other domain messages quote a stream identifier whole, held to 500 characters
  the same way. A contract error renders its first 10 issues and counts the rest ("and K more"), so
  a stored list of many invalid values no longer grows the message; the error object keeps every
  issue. A payload key in a contract issue's JSON pointer, a key in a `metadata_breaches` message,
  and the actor and evaluator `cases history` prints are quoted as stored, with their control
  characters escaped by the text output rule above, so none can forge a line. Treat any output
  read from an untrusted store as untrusted text.
- A clock an earlier build stored that no report can compute with is refused where it would
  overflow. A source clock whose UTC instant falls outside the years 1 to 9999 is
  `clock_out_of_range` from a report, `cases coverage`, `cases changes` or `cases response-gaps`
  and `history_invalid` from `cases correlate`. A detection time whose VER-TFR-EVU deadline
  overflows, or an evaluation `completedAt` whose VDR-TFR-PVR or VER-TFR-MAV deadline does, is
  `clock_out_of_range` from a report only, since no other command computes a deadline. `store
  verify` names all three with the same predicate (ADR 0008 amendment 2026-10-25). A library
  caller's hand-built reporting log is the one other path: `record_response_gaps` refuses a new
  reporting lapse whose VER-TFR-EVU deadline overflows under a class `store verify` checks, as
  `clock_out_of_range`, before it writes anything (ADR 0020, section of 2026-11-28). A clock that
  computes, year 1 with no offset among them, is never refused.
- `store verify` names two current groups a report would publish under one tracking id as
  `tracking_id_collision`, by the report's own rule and in its words (ADR 0008 amendment
  2026-11-03). `cases evaluate` refuses to write such a store, and counts a group no case holds
  yet, and a case whose override no report reads, under the id a report would publish for each
  (ADR 0008 amendment 2026-11-14, fourth). A later `ingest` can still leave one, by bringing a
  group whose correlation id an override already names, and `cases evaluate` then refuses every
  run that does not move a claimant off that id. Every report refuses it. A new override clears it
  where an entry can name a claimant. A match states a context key exactly as stored, so a key of
  only whitespace no longer keeps an entry from naming one (ADR 0008 amendment 2026-11-14, third).
- `ingest` refuses a second identity under a tracking id already held, as `tracking_id_held` with
  nothing recorded and exit 1 (ADR 0008 amendment 2026-11-03, second). A tracking id is 64 bits of
  SHA-256, so one crafted file can hold two identities under one id, and an untrusted file must not
  stop every report. The map reads every `observation.recorded`, so a file colliding with a recorded
  failure, a coverage gap or a superseded reading is refused too. A genuine accident would meet the
  same refusal, about 3e-8 at a million records, and its only remedy today is a separate store. An
  earlier build or a library caller can have left a pair. A live pair is two current groups: verify
  names it, every report refuses it, no override parts it, and `cases correlate` says
  `store_conflict` or, when the first side was already correlated, exits 0 and links the later side
  onto its case. The remedy is a new store rebuilt from sources without that file. A latent pair has
  at most one side current. Every report and `cases correlate` name no collision in it, and `report
  avi` can publish the current side with the acceptance rationale written for the other. On a store
  with no fault `store verify` names it as WARNING `tracking_id_latent_pair` and exits 0, so its
  exit 0 with no warning means no pair; beside a fault it says so once the fault is gone (ADR 0008
  amendment 2026-11-04). The same new store is its remedy. `ingest` closes any id the store holds
  twice: a run bringing either side is refused, a rerun included, so no such run can make a latent
  pair live. A run bringing no identity under that id passes, and a reading of bytes the store
  already holds can still retire a side or bring one back, so verify's answer on such a store can
  move either way (ADR 0008 amendments 2026-11-03, second, and 2026-11-04). The check reads the
  whole log, so a log
  the read path refuses now stops a plain `ingest` as `store_integrity` with nothing recorded: no
  report can read that store and verify names it. Library callers of `record_ingest` have no such
  check. `cases coverage` has none either, because its id needs a second preimage or control of the
  inventory.
- A failure or coverage stream's observation names its clock in its identity, so one whose clock
  has no UTC instant cannot be read at all. `Observation` and the repository refuse it, every
  command that reads the stream refuses it as `history_invalid`, and `store verify` names it as
  `clock_out_of_range` at its sequence (ADR 0008 amendment 2026-11-02). No command writes one.
- The repository validates a contract's `integer` as a JSON integer. JSON Schema alone admits
  `1.0`, which every fold refuses, so the repository refuses it and `store verify` names it as
  `payload_contract_invalid` at its sequence (the same amendment).
- A projection checkpoint must hold a non-negative integer count and a time with a timezone. The
  library's checkpoint reader and its compare-and-swap refuse any other row as
  `EventIntegrityError`, and `store verify` reports it as `projection_checkpoint_invalid`. No
  command reads a checkpoint.
- `store verify` holds the migration records to the schema marker: a record the marker needs
  and the table lacks (`migration_missing`), a record whose description is not the one its
  migration writes (`migration_altered`), and, with the marker in the supported range, a record
  it does not reach (`migration_unexpected`), the trace of a marker lowered after the record was
  written. An append that would mark such a store refuses it as `store_unavailable` and names
  the record, rather than failing on SQLite's unique constraint.
- `store verify` reports a case stream whose id names no tracking id
  (`case_tracking_id_mismatch`), a case stream that does not hold exactly one `case.created` as
  its first event, named at a first event of another type and at every later `case.created`
  (`case_stream_mismatch`), and a case that records a disposition and no evaluation
  (`disposition_without_evaluation`). Every report from the store, `cases list`,
  `cases evaluate` and `cases attest-detection` refuse the first two as `history_invalid`, and
  every report refuses the third. One path does not refuse: `cases attest-detection --case` on a
  stream of the second kind that carries a source timestamp warns `attestation_not_applicable`,
  appends nothing for that case and exits 0, since the attestation would change nothing and the
  command names the case by the id it was given. `--all-missing` refuses such a stream.
- Projection checkpoints are mutable but disposable; durable history remains the rebuild source.
- A failure stream (ADR 0014) is appended in the same transaction that marks the store schema
  version 2, so the marker and the failure commit or roll back together. A hold, a failure stream
  that opens with `failure.held` (ADR 0014, amendment 2026-10-13), marks the store schema version
  3 the same way. A build that predates failure streams refuses a schema 2 store, and a build that
  predates holds refuses a schema 3 store, in `ingest`, `cases`, and `report --db` rather than
  misreading it. Their `store verify` reports a marker they do not open as
  `schema_version_unsupported` (ADR 0004, amendment 2026-10-03); before that amendment it
  reported the failure streams as faults. `store verify` reports a failure stream in a store left
  at version 1, or a hold in a store below version 3 (`failure_schema_unmarked`), a failure
  stream that is not exactly one head and one observation (`failure_incomplete`,
  `failure_overfull`), a head or observation that does not match its stream, an observation whose
  metadata is not what its writer stores (a failure class its codes do not name included), an
  observation carrying a field its writer fixes otherwise (disposition, severity, source
  identifiers, title, description, or an evidence id other than the digest's own), a stream its
  observation opens, or a head and observation that describe two different failures
  (`failure_stream_mismatch`), a hold whose observation no `failure.recorded` stream holds first
  (`failure_hold_orphaned`), and a stream that does not open with `failure.held` holding a system
  observation another failure stream of the digest already holds (`failure_duplicate_observation`).
  The head checks treat `failure.recorded` and `failure.held` alike. Except for the unmarked store,
  `report --db` refuses each of these rather than rendering it.

These controls protect against application mistakes and detectable corruption. They do not make a
database file tamper-proof against a user with direct filesystem write access. File permissions,
encrypted storage, signed export manifests, backup integrity, and retention controls remain
deployment or later bundle requirements. Database files are created with the process umask; set a
restrictive umask or move the file to a protected location on shared hosts.

### Phase 1 policy-source protections

- Runtime policy loading is offline and bounded to an 8 MiB source snapshot.
- SHA-256 is verified against an immutable commit manifest before JSON parsing.
- Dataset version and last-updated metadata must also match the manifest, and so must the
  release baseline: a dataset and a manifest must state the same one or both state none.
- Duplicate JSON keys, non-standard constants, excessive nesting, and excessive values are
  rejected.
- Policy selection uses official structured applicability and class variants; it does not parse
  deadlines from prose.
- Deadline results retain the source rule, profile, commit, version, date, and digest.

### Phase 1 report-schema protections

- Four official schema documents are pinned to one immutable `FedRAMP/schemas` commit.
- SHA-256, `$schema`, `$id`, and `$schemaVersion` are verified before registry construction.
- Every schema is checked as Draft 2020-12 and every `$ref` is pre-resolved.
- The immutable registry contains only bundled resources and has no network retrieval callback.
- Raw report JSON uses byte, depth, and value-count bounds and rejects duplicate keys and
  non-standard constants.
- URI, date, and date-time formats are enforced instead of treated as unchecked annotations.
- Validation issues preserve instance/schema JSON Pointers and exact source provenance.

## Sensitive information

Each evidence artifact requires a sensitivity classification and optional redacted representation.
Reports must disclose sufficient risk information without unnecessarily exposing:

- Credentials or tokens
- Exploit payloads or detailed attack paths
- Internal hostnames and addresses
- Employee PII
- Emergency procedures or bypass mechanisms
- Unnecessary customer or agency identities

Redaction must be explicit and reviewable. It must not silently omit material risk.

A compiled report and its Markdown twin are the provider's and assessor's working record. They
include internal resource identifiers and provider rationale, so redact them before sharing with
an agency. Audience-specific views are a later slice.

A report compiled with `--inventory` carries more of the same: every inventory resource and alias,
the `job` and `sampleGroup` names, the operator's attestation references, and the observed
resources the inventory omits. Redact the coverage block and its Markdown section the same way.

A report compiled with `--changes` carries each change's `source.reference`, `rationale`, and
`job`, and every resource a change names, and the request document from `changes pending` carries
the `source.reference`, the `job`, and the resource names. Redact the changes block, its Markdown
section, and the request the same way.

A report compiled with `--reporting` carries the log's name and each delivery's `reference`, a
ticket or document name the operator chose. Redact the reporting block and its Markdown section
the same way.

## Authorization and trust-center publishing

The hosted/API phase must include:

- Least privilege and role separation
- Just-in-time access where practical
- Strong non-user authentication
- Access inventory and history
- Tamper-resistant audit events
- Availability independent from the monitored service where required
- Encryption in transit and at rest
- Revocation and access review
- Separate public, agency, assessor, and restricted evidence views

## Automated decisions

ComplyRoll may calculate deterministic rule deadlines and identify missing information. It must not
silently make contextual security decisions.

The following require explicit rationale and actor provenance:

- IRV classification
- LEV classification
- PAIN assignment
- False-positive disposition
- Risk acceptance
- KSI sufficiency conclusion

AI-assisted summaries or suggestions must remain distinguishable from provider or assessor
decisions and must cite their underlying records.

## Dependency policy

- Minimize runtime dependencies.
- Pin and verify dependencies in release automation.
- Generate an SBOM for releases once packaging begins.
- Document why security-sensitive parsers and schema validators are selected.
- Never execute imported validation code without an explicit sandbox and trust decision.

ADR 0006 documents the first runtime dependency: the active, MIT-licensed `jsonschema` Draft
2020-12 implementation with its non-GPL format extra. The extra resolves to roughly nineteen
distributions, of which only `rfc3339-validator` (date-time) and `rfc3986-validator` (uri) back
the formats ComplyRoll requires; narrowing the dependency to those two packages, committing a
hashed lock file, and generating an SBOM are still open. The major version is bounded; release
builds must lock, scan, and inventory the resolved dependency graph. `referencing`, which
`jsonschema` already requires and which the same maintainer publishes, is declared directly
because the schema loader imports it; declaring it adds no distribution to the resolved graph.
ComplyRoll owns the offline registry boundary so the validator never retrieves a schema referenced
by untrusted or mutable content. If a GPL-licensed `rfc3987` package is installed alongside,
`jsonschema` prefers it for the `uri` format; keep it out of deployment environments.

## Reporting and sensitive input

Vulnerability reports go through the channel in the repository's root `SECURITY.md`. Real
assessment artifacts routinely carry Controlled Unclassified Information markings and must never
be attached to issues, pull requests, or advisories; reproduce with synthetic fixtures or
redacted copies that keep only rule identifiers and statuses.
