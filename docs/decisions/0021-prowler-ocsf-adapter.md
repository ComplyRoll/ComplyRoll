# ADR 0021: Prowler OCSF adapter

- Status: Accepted
- Date: 2026-12-10

## Context

Phase 3 carries one deliverable from Phase 2: "an initial cloud, container, or CSPM JSON adapter
selected from design-partner demand" (`docs/BUILD_PLAN.md`). Kyle ruled the format on 2026-12-06:
OCSF JSON, over AWS Security Finding Format, Trivy's native JSON, and holding the adapter. The
plan is `Plans/phase3-ocsf-adapter.md`: rulings A to H on 2026-12-06, I to S accepted as written
on 2026-12-08, and the node limit corrected on 2026-12-10. Letters below name the plan's rulings.
The evidence is under `Plans/ocsf-design/`: `R3b-producers.md` for producers, `R3a-ocsf-schema.md`
for the schema, and `external/` for every saved document, with its URL, commit, and SHA-256 in a
`SOURCES.md`. A file and line below is in the saved copy of Prowler at tag 5.54.0
(`external/source/prowler-5.54.0/`) unless another source is named.

"OCSF" is not one format in practice. The published schema (saved at 1.1.0, 1.3.0, 1.4.0, 1.5.0,
1.6.0, and 1.10.0) gives a Detection Finding (`class_uid` 2004) no pass or fail attribute: that
exists only as `compliance.status_id` on a Compliance Finding (2003). `status_id` is the
finding's workflow state (New, In Progress, Suppressed, Resolved, and others), and
`status_code` is "the source-specific status". `time` is `timestamp_t`, milliseconds since the
epoch in every saved `api/data_types.json`, and `time_dt` may omit its zone under the schema's
own pattern. The schema says nothing about how findings are laid out in a file and has no KEV
flag. So each producer invents where its result lives. Prowler and AWS Security Hub differ on
where pass and fail live, what `time` means, and its unit, and a reader for "any OCSF producer"
would be guessing.

Prowler is the one producer whose writer source is public at every release. What it writes, from
that source:

- Every release from 4.0.0 writes Detection Findings, one resource each, product name
  `Prowler`. The check id is `metadata.event_code` (`prowler/lib/outputs/ocsf/ocsf.py:162`), and
  the check's result is `status_code`: `PASS`, `FAIL`, or `MANUAL`.
- `status_id` encodes muting only: New, or Suppressed for a muted finding
  (`ocsf.py:322-335`), which keeps its real `status_code`. A fixed weakness shows as a later PASS
  record, not as a status.
- `time` is integer epoch seconds, `int(finding.timestamp.timestamp())` (`ocsf.py:105-109`),
  where the schema says milliseconds. By default the command-line path writes `time_dt` with no
  offset, as the host's local wall time: a saved AWS sample has `time` 1739539623
  (2025-02-14T13:27:03Z) beside `time_dt` `2025-02-14T14:27:03.913874`. With `--unix-timestamp` the
  timestamp is an integer (`prowler/lib/utils/utils.py:384-390`) and `time_dt` is that instant in
  UTC, with an offset (`tests/lib/outputs/ocsf/ocsf_test.py:139-145`). Every finding of a run
  carries the run's start. Releases 4.0 to 4.4 wrote `event_time`, a naive string, and no `time`
  (`R3b-producers.md` 1.5).
- Prowler's own finding uid is `prowler-{provider}-{check}-{account}-{region}-{resource name}`
  (`prowler/lib/outputs/finding.py:577-583`), built from a display name.
- The resource uid is an ARN on AWS, an ARM id or a bare name on Azure (the published sample's uid
  is `AppInsights`), and an id, the project id, or a service name on GCP. It can be empty
  (`finding.py:585-588` logs and keeps it). The account is `cloud.account.uid`.
- IaC writes `iac` as the account unless the run passes `--provider-uid` (`finding.py:373-376`),
  LLM writes `llm` (`finding.py:392-397`), image writes `image` (`finding.py:550-553`), and a
  plug-in provider supplies its own shape (`finding.py:570-572`). Kubernetes records carry no
  `cloud` object; the cluster has a field of its own only in `unmapped.provider_uid`, which is the
  cluster name in-cluster and the kubeconfig context name otherwise (`finding.py:249-255`), and the
  resource uid is the object's metadata uid where it has one
  (`external/source/prowler-5.54.0-kubernetes/services__core__core_service.py:36-38`,
  `services__rbac__rbac_service.py:89`).
- A file is one JSON array, `[` then each record then `]`, written in append mode
  (`ocsf.py:216-251`; `prowler/lib/outputs/output.py:95-98`). No file is written for a run with no
  findings. Prowler's changelog names unterminated OCSF files fixed in 5.51.0 and truncated files
  fixed in 5.29.1 (`prowler__CHANGELOG.md:149`, `:928`).
- A file is a lower bound. A record that fails to serialize is logged and skipped
  (`ocsf.py:239-242`), a finding that fails to build is dropped, and an operator can filter by
  status (`R3b-producers.md`).
- A file carries no CVE identifier, no OCSF `compliance` object, and no execution status. Control
  mappings sit only in `unmapped.compliance` under Prowler's own framework names.
- Since 5.26.0 Prowler also writes a Compliance Finding file per framework at
  `<output>/compliance/<name>_<framework>.ocsf.json`
  (`prowler/lib/outputs/compliance/compliance.py:114-117`), one record per finding per
  requirement.

The pinned rules dataset (`CR26.v33`) defines a vulnerability to include "misconfigurations,
exposures, weak credentials, insecure services" (`FRD-VUL`), and `VDR-CSO-DET` warns that
detection "is NOT limited to traditional vulnerability scanning or testing". A failed posture
check on a resource is an observation of a vulnerability, as a failed InSpec control already is
under ADR 0013.

One unedited Prowler file has been read, under ruling H: the findings file of one Azure run by
Prowler 5.55.0 against Kyle's personal lab, which is near empty. The file never enters the
repository, and neither does any account, tenant, or user id from it. It holds 44 records at OCSF
1.5.0 (32 FAIL, 11 PASS, and 1 MANUAL) and read with no warning into 44 observations. Its `time` is
integer seconds and its `time_dt` the host's local time with no offset, as the source says. The
seven `.ocsf.json` files in the run's `compliance/` folder are class 2003, and each was refused by
name. Decision 9 gives the record size it showed, and Open risks what it showed of resource uids.

It does not show a second run, an AWS or GCP run, a blank uid, a muted finding, a resource in two
regions, or how many findings a real estate's run holds. Every other saved document was sanitized,
edited, or built by hand (`R3b-producers.md`). So every statement above about AWS and GCP, and any
other that the lab file does not show, still rests on Prowler's source, and documents confirm shape
only.

## Decision 1: Prowler Detection Findings, read by name (rulings A, I, S)

`ProwlerOcsfAdapter` in `src/complyroll/adapters/ocsf.py` is parser `complyroll.ocsf.prowler`,
version `1`, source type `ocsf`, source tool `prowler`. The media type `application/json` is
recorded in provenance and never dispatched on. A file whose name ends in `.ocsf.json`, in any
letter case, is read by this adapter and never sniffed as another format; the arm sits after
`.cdx.json` and before `.cklb` and `.json` in `adapters/stig.py`, in the reading ladder and in the
ladder that names a failed reading's parser. A bare `.json` holding a Prowler array is never read
as one: it stays a CKLB refusal, `CKLB root must be a JSON object`. The root must be an array.
A single object is refused as a format, and so is a newline-delimited file of one record, since
one record and a newline is one JSON object. Two or more newline-delimited records are not JSON,
so they fail to parse, the recordable parse class (`DispatchTests` in `tests/test_ocsf.py`).

The first record decides the producer, the provider, and the release floor, and is checked in
this order: a Compliance Finding (2003) from Prowler is refused with a message that says to pass
the findings file; anything that is not a Detection Finding (2004) with product name exactly
`Prowler` is refused as not a Prowler findings file; then the provider (Decision 2); then the
release floor (Decision 5). Each of these is a format refusal, `artifact_parse_failed` with
`format_rejected`, exit 1, nothing written, and never a detection failure under any flag (ADR 0014
Decision 2). `stigroll` names and skips a Prowler file, as it does a CycloneDX BOM.
Why: Prowler is the only producer whose behaviour is established from source. The parser name
carries the producer, so a later reader for another OCSF producer gets its own name and version
and never supersedes a stored Prowler reading by a version bump.

## Decision 2: AWS, Azure, and GCP; every other provider refused (ruling B)

The first record's `cloud.provider` must be exactly `aws`, `azure`, or `gcp`; the comparison is
case-sensitive, so `AWS` is refused. A record with no `cloud` object or no provider, as a
Kubernetes record has, or whose provider is null or the empty string, is refused with a fixed
message that names no provider. Any other value, `" "`, `0`, and `false` included, is refused by
name: `quoted` takes a bounded prefix of it, then `diagnostic_text` sanitizes and cuts that
before the message carries it (`FormatRefusalTests`).
Why: these three carry an account to scope an id by. IaC, image, and LLM write a constant where
the account goes, so reading them would merge unrelated resources under permanent ids. Kyle first
chose to add Kubernetes, then, shown what Prowler writes as a Kubernetes uid and cluster, deferred
it. It returns as its own ruling once a real cluster file exists.

## Decision 3: the `cloud` resource and its id (ruling C)

Every observation is on a resource of the new type `cloud`. Its id is
`acct:<provider>:<account>/<uid>`: the provider exactly as Decision 2 admits it (`aws`, `azure`,
or `gcp`, none of which holds `:` or `/`, so it needs no escaping), the account from
`cloud.account.uid` with `%` escaped to `%25` and then `/` to `%2F`, then the resource uid
verbatim. Examples: `acct:aws:111122223333/arn:aws:s3:::logs`,
`acct:gcp:example-project-1/4100000000000000001`. A blank, absent, or non-string uid falls back
to `acct-name:<provider>:<account>/<region>/<type>/<name>` with WARNING
`resource_identity_fallback`. The region is `resources[0].region`, the value metadata `region`
and the fold comparison read, and the type is `resources[0].type`; each is escaped as the account
is, and an absent, null, blank, or non-string one is an empty segment, as in
`acct-name:gcp:example-project-1/us-central1//fw-allow-ssh` (no type) or
`acct-name:gcp:example-project-1//DatabaseInstance/sql-example-test` (no region). A blank account,
or a resource with neither uid nor name, fails the reading (Decision 8). The account, uid, name,
region, type, and check id are stripped of surrounding whitespace by the house `text_of`, as SARIF
and HDF are, and their interior is kept exactly. Surrounding whitespace is what Python's
`str.strip()` removes with no argument, every character `str.isspace()` accepts: U+001C to
U+001F, U+0085, U+00A0, U+2028, and U+2029 go at either end, with spaces, tabs, and line breaks.
The composed id and the check id are identity inputs, checked
after that stripping, so a trailing tab is dropped while a NUL or a bidi control is refused
wherever it sits: over 512 characters, or carrying a control, format, or line-separator code
point, they are ERROR `identity_input_invalid`, never repaired (`IdentityTests`). A lone surrogate
never reaches that check: the shared reader refuses it at parse, as `artifact_parse_failed`, for
every JSON adapter.

Each form reads back to exactly one set of parts, so two different sets of parts never share an
id: the first `:` after the kind tag ends the provider, the account, the region, and the type hold
no `/` once escaped, so each `/` before the last member ends a segment, and the uid or name
follows as written. The kind tags differ at their fifth character, so a uid-form id never equals a
name-form id (`test_each_form_reads_back_to_exactly_its_parts`). Two resources that differ only
in what the parts leave out still share one id: two same-named Azure resources in one subscription
do when the uid is only their name (Open risks).
Why: a bare uid is not unique outside AWS (the same bare uid, such as `AppInsights`, can appear in
more than one Azure subscription), so the account scopes it. The provider scopes the account in
turn: the first audit showed one account and uid under two providers minting one id that the
inventory join could not tell apart, and Kyle ruled the provider into the id on 2026-12-11. The
escape keeps an account `/` from ever meeting a uid `/`. The kind tag keeps the uid and name
forms from colliding and leaves room for a namespace form later. A name alone does not identify a
resource: two resources of different types can share one, so Kyle ruled the type into the fallback
on 2026-12-11. Nor do a name and a type: the fifth audit showed two same-named, same-type
resources with blank uids in two regions folding into one observation, so Kyle ruled the region
into the fallback on 2026-12-11. The cost is that a resource whose region is reported
inconsistently across records or runs gets two ids (Open risks). Region stays out of the uid form,
for the reason under Rejected alternatives.
Refusing a long id is forward-compatible: an id never minted can gain a longer form later with no
re-mint.

## Decision 4: one case per check per provider (ruling D)

`context_key` is `prowler|aws`, `prowler|azure`, or `prowler|gcp`. A case is one check id on one
provider, listing every resource in every account that check failed on.
Why: a check id is unique within a provider's check tree, not across providers, so the provider
is the space the id lives in.

## Decision 5: the integer `time`, unit by magnitude (rulings E, Q)

The source clock is the integer `time`. Below 10^11 it is read as seconds, from 10^11 up as
milliseconds (10^11 ms is 1973-03-03), and the result must fall in the years 1970 to 9000 UTC,
the shared clock's range, checked on whole seconds before any `datetime` is built. Booleans,
floats, and strings are refused, and the conversion is integer arithmetic (`ClockTests`).
Metadata keeps three things beside the clock: `time`, re-encoded as JSON, and `time_dt`, kept as
cleaned text, either of which can differ from the file's spelling, and `time_unit`. `time` is the
parsed value encoded again as JSON, kept when it is a string, number, or boolean, so `1.765368e9`
is kept as `1765368000.0` and a string keeps its quotes; a null, array, or object `time` is not
kept, and neither is a number too large for a float, such as `1e309`, which the JSON reader turns
into an infinity that has no JSON spelling. The encoding escapes every character outside
printable ASCII (`"x\u2028y"` is kept as those ten characters), so the text needs no sanitizing
and always reads back as exactly the parsed value. Text over 512 characters is never cut, since a
cut text would not be JSON: it is not kept, `truncated` names `time`, and WARNING
`evidence_truncated` is raised. A usable clock has at most 15 digits, so only a `time` that
already warns `source_timestamp_invalid` can be dropped this way. `time_unit` is the unit read,
kept only when the clock was set. `time_dt` is evidence text, cleaned as every text is: surrounding
whitespace is stripped, U+2028 and U+2029 become line breaks, every other control or format
character is removed except a tab or a line feed, and the result is cut at 512 characters.
`time_dt` never sets the clock.

The first record must carry an integer `time`, or the file is refused as a release before 4.5.0.
That is a type gate on the writer's shape, not a version check: `metadata.product.version` is
never read for it, so a record labelled 4.2.1 with an integer `time` reads, and one labelled
5.54.0 without one is refused. An absent, null, boolean, float, or string `time` is refused, while
a negative or out-of-range integer passes the gate and then warns, when the shared reader can decode
it: an integer of more digits than Python's limit (4,300 by default), anywhere in the file, is a
parse failure, `artifact_parse_failed`, recordable, before any gate. A later record whose `time` is
present but is not a usable integer, null included, raises WARNING `source_timestamp_invalid`;
only an absent `time` does not. An observation left with no clock raises WARNING
`source_timestamp_missing`. Attestation, `--detected-at` or `cases attest-detection` (ADR 0007
Decision 2), is needed only for a reportable case left with no source detection clock: an untimed
PASS opens no case, and a case with a timed OPEN member has that member's clock.
Why: `time` is correct on every Prowler path, and the rule keeps working if Prowler ever writes
milliseconds. A naive `time_dt` is off by the producer host's offset. Releases before 4.5.0 also
lack fields this design reads. Named edge: a seconds value of 10^11 or more, the instant
`5138-11-16T09:46:40Z` and later, reads as milliseconds, so that instant reads as 1973-03-03.

## Decision 6: disposition, muting, and severity (rulings F, J, K)

| `status_code` | Disposition |
|---|---|
| `FAIL` | OPEN |
| `PASS` | PASS |
| `MANUAL` | NOT_REVIEWED |
| anything else, `fail` and a non-string included | UNKNOWN, with WARNING `invalid_status_code` |

`status_code` is cleaned as every metadata text is (Decision 5), and that one cleaned text both
decides the disposition and is stored, so the metadata never contradicts the disposition:
`" FAIL "` is OPEN and stored as `FAIL`, while `" fail "` stays UNKNOWN and is stored as `fail`. A
tab or a line feed inside the text is kept, and U+2028 or U+2029 becomes a line feed, so a `FAIL`
split by any of them is UNKNOWN. Any other control or format character is removed, so a `FAIL` split
by a carriage return is OPEN and stored as `FAIL`, with WARNING `evidence_sanitized`. The match is
case-sensitive.

`status_id` and `activity_id` never move a disposition. A record whose `status_id` is the integer
3 is muted: it keeps its own disposition, so a muted FAIL stays OPEN, `suppressed` is `true` in
metadata, and WARNING `results_suppressed` names it, as SARIF raises for a suppressed result. Only
the integer 3 is muted, not `"3"`, `3.0`, or `true` (`MutedFindingTests`).

`severity_id` 1 to 5 map to informational, low, medium, high, and critical, 6 ("Fatal") to
critical, and anything else, a boolean or float included, to unknown. It is evidence only and
never sets PAIN.
Why: a tool-side mute must not close a finding the evaluator never saw; accepting it is a
recorded ComplyRoll evaluation. `AGENTS.md` forbids deriving PAIN from scanner severity. Deciding
on the stored text keeps one record from saying two things; Prowler writes no padding, so only
hostile or damaged input meets the cleaning.

## Decision 7: repeats fold (ruling L)

Records with the same check id and resource id in one file fold into one observation. The fold
keeps the worst disposition (OPEN, then UNKNOWN, then NOT_REVIEWED, then PASS), the strongest
severity, and the earliest clock among the records whose disposition is the kept one. When none of
those records is timed, the observation has no clock and raises WARNING
`source_timestamp_missing`, even when a record with another result is timed (Kyle's ruling of
2026-12-11, amending ruling L). Title, description, and the other metadata come from the first
record in content order, which compares, in this order, the kept title, the kept description, the
record's own metadata as pairs sorted by key (`suppressed`, `occurrence_count`, and `truncated` are
not among them), the disposition, the severity, whether the record was muted, and the sorted names
of the members cut at a cap; `status_code` comes from the record whose disposition was kept, the
first of the worst in content order, and `time`, `time_dt`, and `time_unit`, with their
`truncated` entries, from the record whose clock was kept, or from that first of the worst when
none of them is timed, so a kept value always names the record that set it. Equal clocks keep the
first in content order. `suppressed` is `true` when any folded record was muted, and
`occurrence_count` counts the records. Each folded record after the first raises INFO
`results_collapsed`, and WARNING `folded_records_differ` names `region`, `resource name`,
`resource type`, or any of them together when the folded records disagree on them. It compares
each value's stripped text before sanitizing and the 512-character cap, so two values that differ
only in what the cleaning removes or cuts still warn. Under the name fallback the region, name,
and type are part of the id, compared as the same stripped text, so only uid-form records can
fold while disagreeing on them. Every choice is a maximum, a minimum, or a
sort over content, so record order never reaches the folded content or the resource id
(`FoldTests`). It does reach the observation id: the artifact digest is of the file's bytes, so a
reordered file is a new artifact whose observations take new ids and fingerprints, as a reordered
file of any format does. The diagnostics are another matter: as in every adapter, their paths are
positional (`[3]`, `[0].status_id`). A diagnostic raised while the records are checked lists its
paths in file order, but `results_collapsed` and `folded_records_differ` are raised as the folds
are assembled, fold by fold in order of check id and resource id and, within a fold, in content
order, so their paths carry input positions in that emission order, not file order. Reordering a
file's records moves the paths and the first detail a diagnostic quotes, never the folded content,
as long as the record now first still passes the format gate (Decision 1).
Why: two records of one check on one resource id would give two observations with one identity,
which the dispatcher refuses as `duplicate_observation_identity`. Prowler's own finding uids are
reported duplicated upstream (`R3b-producers.md` 1.6), so a repeat is not ruled out. The clock
follows the kept result because the third audit showed a timed PASS lending its instant to an
untimed FAIL: the report published a detection time no detection carried, the missing-clock
warning was suppressed, and the borrowed clock verified coverage (Decision 10).

## Decision 8: what fails a reading (rulings M, P, R)

| Input | Result |
|---|---|
| First record is a Prowler Compliance Finding, is not a Prowler Detection Finding (a sole non-object, such as `[false]`, among them), names no provider or an unread one, or has no integer `time` | format refusal (Decisions 1, 2, 5): exit 1 under every flag, never recorded |
| Root is not an array, a newline-delimited file of one record included (one JSON object) | format refusal |
| Truncated or unterminated text, or two or more newline-delimited records | `artifact_parse_failed`, the parse class: recordable with `--record-failed-imports` |
| Empty array | ERROR `no_observations`, the content class: recordable |
| A record that is not an object, breaks the first record's class, product, or provider, has other than exactly one resource object, has a missing, blank, or non-string account, or has neither uid nor name | ERROR `invalid_finding` |
| A record with no check id (missing, blank, or not a string) | ERROR `check_id_missing` |
| A check id or composed resource id over 512 characters or with a prohibited code point, checked after surrounding whitespace is stripped (a lone surrogate fails the parse first, as `artifact_parse_failed`) | ERROR `identity_input_invalid` |

The rows from the empty array down apply only once the format rows pass. The record checks apply
to every record, the first included, but they reach the first record only after it has passed the
format gate, so a sole non-object is a format refusal, never `invalid_finding` or
`no_observations`, while the same value after a valid first record is `invalid_finding`. Any
ERROR withholds every
observation in the file. When at least one record passed, the reading is withheld, a
`partial_reading` under ADR 0014 Decision 2: exit 1, nothing written, and not recordable as a
detection failure. When no record passed there is nothing to withhold, and the reading is a
content failure, recordable as one (`LaterRecordTests`, `EmptyAndLimitTests`). So an over-cap id
beside a record that passes withholds the reading, while the same id as a file's only record is
`identity_input_invalid` with `no_observations`, a recordable content failure. `invalid_finding`
and `check_id_missing` join `CONTENT_CODES` in `adapters/failures.py` (ADR 0014 amendment
2026-12-10).
Why: Prowler writes PASS records too, so an empty array means nothing was checked. Skipping a bad
record with a warning would understate what the file holds; the operator can still get the file
read. A Prowler compliance file repeats each finding once per requirement, so reading it beside the
findings file would count every finding many times. It lives in a `compliance/` folder, so a
recursive glob over Prowler's output reaches it and, as a format refusal, stops the run.

## Decision 9: the limits stay, and what each does (ruling G and the node-limit ruling)

This pull request keeps the house limits, and they run in two places. The shared reader applies
the byte, depth, and node bounds first, for every format and before any adapter sees a record. A
file over 32 MiB is refused unread as `artifact_read_failed`, before it has a digest, so it can
never be recorded. A file over 500,000 JSON values, or 128 levels of nesting, is
`artifact_parse_failed` with a digest: the parse class, recordable with `--record-failed-imports`
(ADR 0014 Decision 1). The plan first called the node limit unrecordable; Kyle ruled on
2026-12-10 that it is the recordable parse failure ADR 0014 says it is
(`test_a_file_over_the_node_bound_takes_the_house_parse_failure`; a synthetic file of 9,000
records, well under 32 MiB, exits 1 from `ingest`, and 3 with the flag). The adapter then runs
the format gate on the first record, and only after it, before any record is checked, counts the
records: more than 50,000 records (`max_results_per_run`) is a parse failure too. The observation
limits run later, as records are read and observations assembled: more than 50,000 observations
(`max_observations_per_artifact`), more than 256 MiB of observation JSON, or one observation over
512 KiB is a parse failure as well. So a Prowler compliance file is refused by name, and any other
file this adapter does not read is refused as a format, only while it is within the byte and node
bounds. Past 500,000 values it is a recordable parse failure that names no format, and past
32 MiB an unrecordable read failure
(`test_the_node_bound_runs_before_the_format_gate_at_the_defaults`,
`test_the_format_gate_runs_before_the_record_bound_at_the_defaults`).

The node bound, not the record bound, sets how large a file can be read. Two figures follow, and the
second is the one to plan by.

The fixtures' shape: counted as the shared reader counts them, the read fixtures' records carry 76
to 90 JSON values each (85 to 90 on AWS), so the bound falls between about 5,500 and 6,600 of those
records: 5,555 copies of the 90-value AWS record in Prowler's framing (20.0 MB, 19,992,446 bytes)
read, and 5,556 (19,996,045 bytes) fail to parse. The fixtures are smaller than the lab run's
records, so this figure describes only them.

The lab run's shape: its 44 records carry 92 to 275 values each, 181 on average, so about 2,750
findings of that shape fit. Its records repeated with distinct uids read at 2,768 (499,923 values)
and fail to parse at 2,769, with the file still under the byte bound. The mean comes from one run of
one near-empty Azure lab, so another account's may differ. About 31% of those values sit under
`unmapped.compliance`, which count although the adapter never reads them, and a record is 3.8 to 7.1
KB of compact JSON, 5.3 KB on average. The sanitized samples of 4.5.0 and later measure 83 to 124
values and about 2 to 4 KB of compact JSON per record (`Plans/ocsf-design/skeptic-plan.md`). How
many findings a real estate's run holds was never measured: a near-empty lab's 44 say nothing about
it.

The record bound can fire first only when records average under 10 values, and the smallest
first record the adapter reads carries 14 and the smallest later record 13, since only the first
must carry `time` (each stripped of every member it can lose), so the 50,000-record bound is a
backstop: it catches a file of tiny records that would fail anyway, such as a valid first record
followed by bare numbers (with 49,999 of them the file is a withheld reading, with 50,000 the
recordable parse failure). Record-by-record reading with a higher byte ceiling is a second pull
request, designed only on a measured real cloud file, so it may fall to a later leg. The lab run
gives it a real record's size, not a real estate's finding count.

The shared JSON helper decodes the whole file before it walks it, so its peak memory scales with
the file before the node bound refuses it: the first audit measured a peak of about 73 to 183 MiB
for arrays of 1 to 4 MB that the bound refused. That is a property of the house helper, shared by
every JSON adapter, and this pull request does not change it; the byte bound caps it. The shared
sanitizer is the same: it builds a whole member before the cap applies, so one huge member costs
memory in proportion to its length even though at most 512 characters are kept. The third audit
measured a peak of about 267 MiB for a single 12 MB record whose title was non-Latin-1 text. That
is a house property too, bounded by the byte limit, and not changed here.
Why: designing a streaming reader on an estimate would guess at the size it has to meet.

## Decision 10: coverage (ruling O)

Coverage reads a Prowler observation under ADR 0015 Decision 7, unchanged. A FAIL (OPEN) or a PASS
with a usable source clock by the cutoff verifies the clocks of an entry marked machine-based. A
MANUAL (NOT_REVIEWED) or UNKNOWN one with such a clock examines the resource without verifying
it. One with no clock, whatever its result, neither verifies nor examines: it is listed
separately, as untimed evidence. Two exceptions hold: evidence dated after the entry's
decommissioning is listed separately and sets no clock, and evidence for a resource with no
inventory entry, dated by the cutoff or untimed, is only counted in the unregistered list. A
folded observation's clock comes only from records with its kept result (Decision 7), so a FAIL
never verifies by a PASS's or a MANUAL's time. An inventory entry matches only by the exact pair,
so it must name the resource as `cloud` with the observation's resource id, in whichever form it
was minted (`acct:` or `acct-name:`), or carry that pair as an alias
(`tests/golden/vdt-ocsf-coverage.json`).
Why: a check that ran and failed shows detection reached the resource as surely as one that
passed, as for every source but CycloneDX. A PASS is never worded as proof that the resource is
free of weaknesses or as proof of a KSI.

## Decision 11: what is read, and what is not (ruling N)

| Observation field | From |
|---|---|
| `source_record_id` | `metadata.event_code`, the check id |
| `resource` | `cloud`, Decision 3 |
| `context_key` | `prowler|<provider>`, Decision 4 |
| `observed_at` | `time`, Decision 5 |
| `disposition` | `status_code`, Decision 6 |
| `source_severity` | `severity_id`, Decision 6 |
| `title` | `finding_info.title`, cut at 512 characters |
| `description` | `status_detail` when its cleaned text is not empty, else `finding_info.desc`, cut at 4,096 |
| `source_identifiers` | always empty |

Metadata is a fixed vocabulary of 17 keys: `provider`, `account`, `region` (from
`resources[0].region`, which the 5.54.0 writer sets from the same value as `cloud.region`,
`ocsf.py:138`, `:207`), `resource_name`, `resource_type`, `service` (`resources[0].group.name`),
`partition`, `finding_uid` (Prowler's own uid, never identity), `ocsf_version`, `prowler_version`,
`status_code`, `suppressed`, `time`, `time_dt`, `time_unit`, `occurrence_count`, and `truncated`,
which lists the members the caps cut. Every text is sanitized and cut at the shared caps with the
house `evidence_sanitized` and `evidence_truncated` warnings, with two exceptions: `time` is kept
as JSON, escaped and never sanitized or cut, so past the cap it is not kept, though `truncated`
names it (Decision 5); and a `status_detail` that cleans to nothing is discarded for
`finding_info.desc` and raises no warning for what its cleaning removed.

`unmapped`, `remediation`, and a resource's `data` member are never read, so Prowler's control
mappings (`unmapped.compliance`) are not carried. A Prowler file names no CVE, so `--kev` matches
nothing in it.
Why: the mappings are the tool's claims under its own framework names; adding them later is
metadata and re-mints nothing. The finding uid is built from a display name, has been reported
duplicated upstream, and changed format across releases (`R3b-producers.md` 1.6).

## Decision 12: fixtures and goldens

The fixtures are synthetic, written in Prowler's exact framing: `[`, each record as
`model_dump_json(exclude_none=True, indent=4)` joined by `,`, then `]`, with no newline between
records and none at the end (`FixtureFramingTests`). They use `example.test` names, the AWS
documentation account id, and no detail from any real run. Read: `prowler-aws.ocsf.json` (the
5.54.0 writer, OCSF 1.5.0, host UTC-7, five records including a log group ARN ending `:*` and
a muted FAIL), `prowler-azure.ocsf.json` (the 5.4.0 sample shape, OCSF 1.4.0, host UTC+1, the
bare uid `AppInsights` in two subscriptions, the second `sandbox/dev%test` to prove the escape), and
`prowler-gcp.ocsf.json` (the 5.4.0 sample shape, host UTC+0, a repeated FAIL that folds and a
blank uid that falls back to its region, type, and name). Refused: `prowler-4.2.1-aws.ocsf.json`,
`prowler-iac.ocsf.json`, `prowler-kubernetes.ocsf.json`,
`prowler-compliance-cis-3.0-aws.ocsf.json`, and `prowler-long-id.ocsf.json`, whose 576-character
resource id withholds the reading. Not confirmed from saved evidence: the member order of
`finding_info.analytic`, the field order of the compliance class, and the IaC check id
`AVD-AWS-0088`. The reader depends on none of them.

`tests/golden/vdt-ocsf.*`, `historical-ocsf.*`, and `vdt-ocsf-coverage.*` are new, with the
inventory `tests/fixtures/inventory-ocsf.json`. `vdt-ocsf` and `historical-ocsf` are reproduced
byte for byte on the stateless path in every argument order and on the persisted path in every
ingest order (`OcsfGoldenTests`, `OcsfPathEquivalenceTests`). No earlier golden moved.

## What a posture check evidences

A Prowler FAIL is an observation that a resource was, at the run's start, in a state one
Prowler check judges weak: a vulnerability in `FRD-VUL`'s sense, whose case runs the same
evaluation and response clocks as any other. A PASS is an observation that one check found one
resource in the state the check looks for, at that instant. Neither is a KSI result or proof of a
KSI, neither sets PAIN, and a PASS is never proof that the resource is free of weaknesses. A
MANUAL record is a check Prowler leaves to a person, NOT_REVIEWED.

The absence of a record proves nothing. A file is a lower bound (Context), so a resource missing
from it was not shown to be clean. A missing-service finding sits on a made-up id: Prowler reports
a service that is not set up on an id no real resource has, such as the FAIL on an ARN ending
`analyzer/unknown` in a saved documentation sample
(`external/real/prowler-docs/prowler-import-findings-sample.json`). So that FAIL and a later PASS
for the same service can sit on different ids, and the evidence of the fix sits on a resource the
FAIL's case does not list.

## Worked examples

`complyroll report vdt` over the three read fixtures, as `docs/CLI.md` gives it, reports seven
cases from twelve observations: five from AWS, four from Azure, and three from GCP, eight of them
OPEN. Each case is one check on one provider, detected at its run's `time`. The muted FAIL is
one of them. The two `AppInsights` resources, one per subscription, are the one case with two
members. The GCP firewall's two records fold into one observation, and its blank-uid database
reads `acct-name:gcp:example-project-1/us-central1/DatabaseInstance/sql-example-test`. `ingest`
records 5, 4, and 3 observations and `cases correlate` creates seven cases.

`tests/golden/vdt-ocsf-coverage.*` inventories five `cloud` entries: the `:*` log group and an S3
bucket by their `acct:` ids read `current`; the Azure storage account, whose id reads
`acct:azure:<subscription>//subscriptions/...` because its ARM id starts with `/`, reads
`current`; a bucket no record names reads `missing`; and the AWS root, keyed by its bare ARN with
the `acct:` id as an alias, reads `current` through the alias. Seven observed resources are
listed as unregistered, the escaped `acct:azure:sandbox%2Fdev%25test/AppInsights` among them.

## Consequences

- One case per check per provider spans every account. A fix on some resources cannot be
  recorded as a partial remediation of the case, and a FAIL after a recorded remediation reads as
  a recurrence (ADR 0019).
- An AWS id repeats the provider and the account
  (`acct:aws:111122223333/arn:aws:...:111122223333:...`), and an inventory entry must use the
  observation's resource id or an alias to match.
- In the affected-resources line, the coverage and change tables, and the evidence lists, the
  Markdown twins escape a `cloud` id so none of its punctuation opens an inline construct: a
  backslash, a backtick, `*`, `_`, `~`, `[`, `]`, and `|` take a backslash, and `<`, `>`, and `&`
  become `&lt;`, `&gt;`, and `&amp;`. The `:*` log group prints `:\*`, two such ids on one line no
  longer pair into emphasis, and an id holding `[shown](https://example.test/a)` prints as written,
  not as a link. The escape covers no other place: a recorded gap case's Description and the
  diagnostic messages name the id in prose, unescaped but for the four characters every text
  escapes (a backslash, `|`, `<`, `>`), so such an id can still open a link there. Other resource
  types keep the four-character escape everywhere, so no earlier golden moved; escaping their ids,
  and any id or producer text inside prose, is still the queued Markdown-escaping item. The escape
  follows the type, whatever the source (Kyle's ruling of 2026-12-11): an operator inventory or
  change entry that already used type `cloud` sees its ids escaped more than before this change in
  those places, while its JSON is unchanged; no earlier golden holds a `cloud` id, so none moved.
  A renderer with GFM's extended autolinks may still show a `www.` or `https://` run or an email
  address inside an id as a link whose text is that run; the escape does not stop those. The JSON
  report always carries the id exactly. An Azure id reads `acct:azure:<sub>//subscriptions/...`,
  correct but easy to mistake for a typo, and the escaped account prints as `%2F` and `%25` for a
  reader to decode.
- A file over the node bound is refused whole, recordable only as a parse failure: about 2,750
  findings of the shape one lab run wrote, the figure to plan by, or about 5,500 of the fixtures'
  smaller shape (Decision 9). One over 32 MiB is not recordable at all. One withheld reading, or one
  compliance file within the bounds, stops an `ingest` or `report` glob.
- Changing the id form, the escape, or the context key re-mints observations or cases, so each
  needs a parser-version bump. Changing the clock rule mints no new id, since the clock is not part
  of an observation's identity or a case's key, but it changes the evidence an observation carries
  and the detection time a case reports, so it needs a bump too.
- The inventory holds at most 20,000 entries (`MAX_INVENTORY_RESOURCES`, ADR 0015 Decision 5), and
  a real estate's cloud resources can approach that.
- A store that recorded a Prowler content failure under `check_id_missing` or `invalid_finding`
  fails `store verify` (`failure_stream_mismatch`) on a build from before this change, as a store
  holding the CycloneDX codes does on a build from before them; no version marker is added. One
  under `identity_input_invalid` alone stays readable there, since that code was already in the
  vocabulary.

Follow-ups, none built here: record-by-record reading for large files (PR 2, ruling G); Kubernetes
(Decision 2); AWS Security Hub and other OCSF producers; Compliance and Vulnerability Findings;
Prowler's control mappings; Markdown escaping of other ids and of prose.

## Open risks

- On AWS and GCP the id rests on uid shapes read from source and sanitized samples: no real uid from
  either has been seen. On Azure the real uids seen are those of one lab run (Context), nine
  distinct ones over all its files.
- A bare Azure uid is scoped only by its subscription. Two resources of one name in one
  subscription, in two regions or resource groups, mint one id and fold into one observation:
  the worst result is kept and the second resource is not kept apart. `folded_records_differ`
  warns only when their region, name, or type differs, so a same-region pair from two resource
  groups, of one name and type, folds with no warning at all, only INFO `results_collapsed`.
  The first audit showed the fold and the second the silent fold, both on synthetic records, and
  the fourth reproduced it. Kyle ruled on 2026-12-11 to read bare Azure uids as now and to decide
  on a real Azure file whether they need more scope. The lab's Azure run, read since, shows no
  collision. Two same-named network security groups in two resource groups carry full ARM ids that
  name the group, so they stay two resources. The published sample's bare `AppInsights` did not
  appear: in that run the Application Insights check carries the subscription's ARM id,
  `/subscriptions/<id>`. The bare names seen are `authorizationPolicy` and `Conditional Access
  Policy`, both Entra's with the tenant id as the account, so each is one per tenant; the other bare
  uids are Entra GUIDs. On that reading Kyle ruled on 2026-12-11 to keep the id form as it is. Still
  open: whether a check that a near-empty lab did not exercise writes a bare uid that two resources
  of one subscription share.
- The same collision reaches the name fallback: two Azure resources with blank uids in two
  resource groups, of one provider, subscription, region, type, and name, share one `acct-name:`
  id and fold with no warning that they differ (the sixth audit, on synthetic records). It is the
  same class of risk as the bare uid above. The lab's Azure run holds no blank uid, so none of its
  records reached the fallback. Whether a real Azure record does, and whether two would then share
  an id, stays open.
- A GCP uid can be a name as well: Prowler takes the check's explicit id, else the resource
  object's `id`, else its `name` (`prowler/lib/check/models.py:823-828`), and the published sample
  holds the service name `containeranalysis.googleapis.com` as a uid, at region `global`. Whether
  one such uid can repeat across regions in one project depends on GCP checks that were not saved;
  if it does, the records of one check fold into one observation, and `folded_records_differ` names
  the region.
- Azure resource ids (ARM ids) compare without regard to letter case, but the adapter keeps a uid as
  written, so one resource written in two casings would be two ids. The lab's Azure run spells each
  uid one way throughout. Whether a later run spells it the same way stays open, since only one run
  was read.
- One Entra user can have two ids. In the lab's Azure run one check reports a user under the tenant
  id and another reports the same user under the subscription id. The account is part of the id, so
  that one resource is two. An inventory entry matches by exact pair, so an entry that names one id
  does not read the evidence under the other, which is only counted in the unregistered list when no
  entry names it. The entry covers both when it carries the other id as an alias (ADR 0015 Decision
  7). How many checks do this, and whether other Entra resources are reported both ways, was not
  measured.
- A resource read under the name fallback whose region is reported inconsistently, between
  records or between runs, gets one id per region spelling: its observations do not fold, a case
  can list it once per id, and coverage under one id does not reach an entry naming the other.
  Prowler's region for a global service is its own convention, so an inventory entry for a
  name-form resource must spell the region as Prowler writes it. The lab's Azure run holds no blank
  uid, so it has no name-form resource to check. Whether real records keep one region per resource
  stays open.
- A record with neither a resource uid nor a name is `invalid_finding`, so beside records that
  pass it withholds the whole file, a partial reading that cannot be recorded. Prowler's own
  source says records without a name exist, `# TODO: in Azure, GCP and K8s there are findings
  without resource_name` (`finding.py:576`), and it logs and keeps an empty uid
  (`finding.py:585-588`), so a record with neither can reach a file. The lab's Azure run holds no
  blank uid and no blank name. No GCP file has been read, and a near-empty lab does not show that
  every Azure check writes one or the other, so the risk stays open.
- A resource read under the name fallback in one run and with a uid in a later run becomes a
  second resource: `acct-name:` and `acct:` ids never link, so a case can list it once per id, and
  coverage evidence under one id does not reach an inventory entry or alias that names only the
  other. The lab's Azure run holds no name-form resource and is one run, so it cannot show a change
  of form. Whether a real resource changes form, and what field could link the two, stays open.
- A real estate's resource id may pass 512 characters. AWS's length limits for log group names
  and IAM paths were not saved; if a real file holds one such id, the whole file is withheld. The
  longest uid in the lab's Azure run is 138 characters; no AWS file has been read.
- The real record size in Decision 9 is the mean of one near-empty lab run, and a real estate's
  finding count was not measured. Its file may need PR 2 before it reads at all.
- Finding-uid and resource-uid stability across two runs, and across a Prowler upgrade, is
  inferred from code, not observed.
- Store and history behaviour at a daily Prowler volume was not measured.
- A muted FAIL stays open; an operator who muted a finding in Prowler must still record an
  evaluation in ComplyRoll.

## Not verified

- No unedited AWS or GCP file was read. Statements about both, and any other about Prowler that the
  one Azure file does not show, rest on its source code; saved documents confirm shape only.
- One unedited Azure file was read (ruling H, Context), from one Prowler 5.55.0 run of a near-empty
  lab. It does not show a second run, a blank uid, a muted finding, a resource in two regions, or a
  real estate's finding count.
- AWS Security Hub's export layout, and whether its uids are stable, need an AWS account.
- No vendor CSPM tool's OCSF output was found in public, and Prowler's SARIF output was not read.

## Rejected alternatives

- Reading Security Hub Compliance Findings now: one sanitized sample, and the export layout is
  unknown (A).
- Reading any producer by the schema alone: the schema does not say where a posture result lives
  for class 2004 (A).
- Kubernetes now, scoped by `unmapped.provider_uid`: no real record, and the cluster has a
  field of its own only there, since 5.19.0 (B). The two forms put to Kyle,
  `k8s:<cluster>/<namespace>/<uid>` (never merges, but a recreated pod is a new row) and
  `k8s:<cluster>/<namespace>/<name>` (readable, but merges kinds that share a name), wait for a real
  cluster file.
- Every provider read by shape: IaC, image, and LLM merge unrelated resources (B).
- The uid verbatim as the id: same-named resources merge across subscriptions and projects (C).
- Account, region, and uid in the uid form: Prowler's region for a global service is its own
  convention, so an operator could not predict the id (C). The name form takes the region anyway,
  since a name is scoped by much less than a uid (ruled 2026-12-11).
- `acct:<account>/<uid>` and `acct-name:<account>/<name>`, the forms before 2026-12-11: one
  account and uid under two providers, or two types sharing a name under the fallback, minted one
  id (first audit; ruled 2026-12-11). `acct-name:<provider>:<account>/<type>/<name>`, the
  fallback between that ruling and the next: two same-named, same-type resources in two regions
  minted one id (fifth audit; ruled 2026-12-11).
- Refusing bare Azure uids, or requiring a resource namespace, now: when this was ruled, no real
  Azure file had shown how often a bare uid repeats within a subscription (ruled 2026-12-11; Open
  risks). The one read since holds no bare uid that two resources share.
- `prowler` as the context key: two providers' checks would share a case if they ever shared an
  id (D). Per tool, provider, and account: more cases, in exchange for rating one check
  differently per account (D).
- Preferring `time_dt` when it carries an offset: one more field for no gain, since the
  command-line path writes one only with `--unix-timestamp`, where `time` already holds the same
  instant (E). Milliseconds as the schema says: every Prowler file
  would date to January 1970 (E).
- A muted FAIL as NOT_REVIEWED: a tool-side mute would drop it out of reports (F).
- Raising the byte and node ceilings in this pull request: a whole-file parse of a few hundred
  MiB costs gigabytes of memory (G). No second pull request at all: operators would split runs by
  service or region (G).
- Running `prowler iac` here as the real-run check: it proves framing and time fields only, for a
  provider this adapter refuses (H). Building on source evidence alone, with no real file read
  before the commit (H).
- Sniffing a bare `.json` as Prowler (I), and skipping a bad record with a warning (P).
