# ADR 0005: Select policy from a verified FedRAMP rules snapshot

- Status: Accepted
- Date: 2026-08-20

## Context

Phase 1 must calculate Class B and Class C VDR and VER deadlines without maintaining a second
hand-written policy table. Every result must identify the official rule, dataset version, commit,
and digest that supplied it. Policy loading must also remain offline and reproducible on hardened
workstations.

The official `FedRAMP/rules` dataset represents certification applicability at the rule-subset
level, type-specific rules under `all`, `20x`, or `rev5` scopes, class variants under
`varies_by_class`, and response targets under structured `pain_timeframes` entries.

## Decision

ComplyRoll bundles the exact official dataset bytes identified by
`fedramp-rules-source.json`. Loading calculates SHA-256 before parsing and rejects content whose
digest, dataset version, or last-updated value differs from the manifest. JSON parsing is bounded,
rejects duplicate keys and non-standard constants, and does not use the network at runtime.

The initial policy selector supports provider-facing FedRAMP 20x Program profiles for Class B and
Class C. It selects VDR and VER rules only when the official subset applicability includes the
profile's certification type, path, class, and affected party. It merges the `all` and `20x`
scopes, resolves the matching class level, and preserves the rule identifier, force, statement,
timeframe, and PAIN response matrix.

Deadline results contain the source rule and complete policy provenance. Evaluation begins at
detection, response begins at completed evaluation, and the 192-day acceptance threshold only
flags that provider categorization is required. It never accepts risk automatically. N1 has no
response deadline in the structured matrix and remains routine provider operations.

ComplyRoll calculates structured hours, days, and weeks as elapsed UTC durations. Months and years
use calendar arithmetic in UTC and clamp to the last valid day of the destination month. Business
days fail closed until an explicit holiday and timezone calendar is selected.

ComplyRoll does not derive a timeframe from prose. In the current pinned dataset,
`VDR-TFR-NMV` states three months but does not include `timeframe_type` and `timeframe_num`; the
selected rule therefore has no calculable direct timeframe. KEV due dates also remain external
inputs from the applicable CISA catalog rather than being inferred from FedRAMP prose.

Golden test fixtures record the expected Class B and Class C matrices for regression detection;
runtime calculations always read the verified official dataset.

## Consequences

Benefits:

- Rule changes require a new manifest and verified snapshot rather than application-code edits.
- Every calculated deadline carries reproducible source provenance.
- Class differences in force, recurrence, evaluation, and PAIN response targets remain explicit.
- Missing structured source data blocks calculation instead of producing an undocumented default.

Costs and limits:

- The full official dataset adds roughly 555 KiB to the package.
- Full JSON Schema validation is deferred to the schema-resolution slice; this loader validates
  the structures it consumes and verifies the dataset digest, while the manifest pins the schema
  digest for that follow-on work.
- Class A, Class D, Rev5, Agency-path, and non-provider policy selection are not yet supported.
- Business-day and KEV deadlines need separate authoritative calendars or source inputs.

## Rejected alternatives

Hardcoding the published deadline tables was rejected because it would create an unversioned
second policy source. Parsing numbers from human-readable rule statements was rejected because it
would be brittle and could silently misinterpret future language. Fetching rules during every run
was rejected because it would break offline reproducibility and historical report regeneration.

## Amendment 2026-09-16: re-pin to rules 2026.09.13.02

The bundle now pins `FedRAMP/rules` commit `58487bda77d76d9ce334304ec2e779ece7cc7d54`, dataset
version `2026.09.13.02`, last updated 2026-09-13, SHA-256
`64915d88e72353c95f321ea4a9014516ac9441972cbd7f3d1abef7d1514c8fc8`, and the schema at that
commit, SHA-256 `eb4710bee0b06d0f8f803302ac2e88b934ef2bc942d0b548738c7304f0cb418f`. The process
this record describes was followed as written: the manifest records the new commit, retrieval
time, version, last-updated value, and both digests, and the loader verifies them before any
rule is selected.

The paragraph above that gives `VDR-TFR-NMV` no calculable direct timeframe records the dataset
as it stood at `2026.07.14.01`. ComplyRoll raised that gap as FedRAMP/community discussion 164
and FedRAMP fixed it in `2026.09.13.01` (upstream pull request 28): the rule now carries
`timeframe_type` `months` and `timeframe_num` `3`, so `SelectedRule.timeframe` and
`deadline_for_rule` return the three-month clock for Class B and Class C. The report compiler
computes no per-vulnerability deadline from it, because the rule is a recurrence clock on each
non-machine-based information resource and ComplyRoll has no such records yet; that clock
belongs to the coverage and freshness slice of Phase 2. The same upstream change gave the schema
optional `timeframe_num_min` and `timeframe_num_max` for `CCM-QTR-SAR`, a rule outside the
selected VDR and VER scope. The loader does not read the range fields, and a selected rule that
carried `timeframe_type` without `timeframe_num` is still refused. Within the VDR and VER
documents, the only other change between the two pins is the `terms` array of 41 rules, which
the selector does not read; `2026.09.13.02` (upstream pull request 29) touched only those arrays
and the FRD definitions. The selected rule count stays at 36 per class, and every other
timeframe, force, and PAIN matrix is unchanged, as the policy golden shows.

## Amendment 2026-09-25: the KEV source input exists

The sentence under Decision that keeps KEV due dates as external inputs from the applicable
CISA catalog, and the Consequences line saying KEV deadlines need a source input, are answered
by ADR 0012. The catalog is supplied per run through `--kev`, never fetched, bundled, or
stored, and it is pinned in the published report by the SHA-256 of the bytes that were read.
`VDR-TFR-KEV` itself is still selected from the verified dataset in the ordinary way, so its
force, name, and null timeframe come from the rules commit and not from this compiler; a
selected policy that lacks the rule raises `kev_rule_unavailable` rather than supplying one.
Business-day deadlines still have no authoritative calendar and remain unsupported.

## Amendment 2026-11-29: re-pin to rules 2026.11.02.01

The bundle now pins `FedRAMP/rules` commit `64fa769510416fa75fd00a4689466094265b8083`, dataset
version `2026.11.02.01`, last updated 2026-11-02, SHA-256
`782faecae3eee4aa2aa9d32cdb0de4c929524f2e41dc1f3d143a94a9ca64c4e3`, and the schema at that
commit, SHA-256 `2fb59963b5b9161acb1354a2b76fda8b8a832275e1ac1ad93315c031ca350f8d`. It is five
upstream commits past the earlier pin (pull requests 36, 40, 37, and 51, and one direct commit).
The process this record describes was followed as written: the manifest records the new commit,
retrieval time, version, last-updated value, and both digests, and the loader verifies them
before any rule is selected.

Within the VDR and VER documents the selector reads, no rule was added or removed (18 and 23),
and no timeframe, force, class, or PAIN matrix entry moved, as the policy golden shows: its only
changed lines are the three source values. What did change there:

- Fourteen rules gained a `controls` array of NIST SP 800-53 identifiers and a matching
  `updated` entry dated 2026-10-13: ten in VDR (`VDR-CSO-DET`, `-RES`, `-FAV`, `-ADT`, `-DAC`,
  `-MSP`, `-AKE`, `-SIR`, `VDR-TFR-PDD`, `-PVR`) and four in VER (`VER-EVA-EPA`, `-EFA`,
  `VER-RPT-PER`, `-VDT`). The selector reads neither field.
- `VER-EVA-EPA` changed on 2026-10-05. Its statement now asks for the "likely potential agency
  impact", and its list of Potential Agency Impact N-ratings begins with a new **N0**:
  "Exploitation is extremely unlikely to have any adverse effects on agencies that use the cloud
  service offering." The upstream note reads "added PAIN0 to clarify that likely potential
  agency impact can be entirely mitigated/remediated." Its `terms` array gained "Likely".

ComplyRoll does not accept N0 with this pin. An evaluation, a reduction, or a planned target
that states a rating of 0 is refused as before, and `PainRating` still runs from N1 to N5. Two
things stand in the way. First, no `pain_timeframes` matrix at this commit has a key `0`: each
carries the keys `1` to `5`, and where a rating has no target, as N1 has none in
`VDR-TFR-PVR`, its key is present and empty. The dataset says "no target" of N1 and says nothing
of N0. Second, what a zero rating does to an open response clock, to a reduction event, and to
acceptance is a policy decision this record does not make. It needs its own decision record.
Until then the limit is stated in `docs/FEDRAMP_2026_MAPPING.md`, and a provider who rates a
vulnerability N0 cannot record that rating in ComplyRoll.

The schema at the new commit adds optional `issue` URIs to update-history entries, an optional
boolean `notification[].optional`, and `g` and `G` to the shared class enumerations, and it
rewords the description of the normative-force enumeration. None is inside the fields the loader
parses, and the loader accepted the new dataset unchanged.

## Amendment 2026-12-05: a class entry overrides its rule

The Context says the dataset carries class variants under `varies_by_class`, and the Decision
says the selector "resolves the matching class level". Both described one shape: a rule that
varies by class carried no force, statement, or timeframe of its own, and each class entry was a
complete copy. `FedRAMP/rules` commit `43e916b3ad2c2a82b1bc682df894ec10de25f195` (dataset version
`33`) changed the shape: shared fields moved up to the rule, a class entry carries only what
differs, and an entry may say the rule does not apply to its class. The bundle does not pin that
commit. This amendment changes only how the selector reads, so that it reads both shapes before
the pin moves.

From this amendment the selector reads a class entry as an override of its rule:

1. **Content is inherited field by field.** The effective rule for a class is the rule's own
   fields with the class entry's fields replacing them. A field the entry carries replaces the
   rule's value whole, a PAIN matrix included: two matrices are never merged. A field the entry
   omits is inherited, and a class with no entry inherits the whole rule. The fields are force,
   statement, timeframe, and PAIN matrix; no other content field of an entry is read, and a
   rule's name is the rule's own. The older shape is the case where the rule carries none of
   these fields itself, so valid data in that shape reads as it always did. A rule in that
   shape with no entry for the selected class is still refused, now for the force it lacks.
2. **A class entry may switch its rule off.** `applicable: false` in the selected class's entry
   means the rule does not apply to that class. The rule is left out of the selected policy and
   its identifier is kept in `SelectedPolicy.not_applicable`, in rule-identifier order. Asking
   the policy for it raises the `PolicyRuleNotFoundError` any unselected rule raises, with a
   message that reads "is not applicable to Class B" where an unknown rule reads "is not
   selected for Class B". Nothing else in a not-applicable entry is read.
3. **A class entry may switch its rule on.** `applicable: true` selects the rule for a class its
   subset's class list omits. Only the class list yields. The subset's certification type, path,
   and affected party still decide whether the selector reads the subset at all, and no rule
   overrides them.
4. **Unclear data is refused**, each time with a `PolicyDataError` that names the field.
   `varies_by_class` must be an object whose keys are among `a`, `b`, `c`, and `d`, the keys
   the upstream schema defines at both commits, so an entry under a key such as `B` is never
   read as a class with no entry. The selected class's entry must be an object and its
   `applicable` a boolean; another class's entry is not read. That entry may not carry a null
   for force, statement, any timeframe field, or the PAIN matrix: a null there would erase an
   inherited value. A rule left after inheritance with no force, no statement, or half a
   timeframe is refused. So is one left with a timeframe both as a single number and as a
   range (`timeframe_num_min`, `timeframe_num_max`). The selector reads only the single
   number, so an entry that gives a range would otherwise leave the rule's own number
   standing. This is stricter than the upstream source schema at `43e916b3`, which lets a
   rule and its entry give one form each; it matches the `effective_rule_content` definition
   that schema adds for a resolved rule, which allows one form or the other. At the bundled
   commit the rule definition carries that constraint itself and an entry has no range
   fields. A required operational rule that is not applicable to the class refuses the
   policy, and the error says that is the reason. A rule identifier that is selected or
   marked not applicable more than once is a duplicate. A copy passed over because its subset
   omits the class is not counted, as before.

To find a rule that switches itself on, the selector now reads the rules of every
provider-facing subset of the profile's type and path, not only the subsets that list the class.
In such a subset these are refused where they were once never read: a rules collection or a
rule that is not an object, a `varies_by_class` that is not an object or carries an unsupported
key, a selected class's entry that is not an object, and an `applicable` that is not a boolean.
A rule's force, statement, timeframe, and PAIN matrix, and the null and range checks on them,
are still read only when the rule is selected.

This follows upstream's own resolver, `tools/src/class-content.ts` at that commit.
`resolveClassContent` spreads the class entry over the rule and drops `applicable` from the
result, and `getApplicableClasses` starts from the class lists of the subset's definitions and
lets each entry add or remove its own class. The upstream schema at the same commit agrees: a
rule must carry `statement` and `force` itself or carry `varies_by_class`.

The resolver reads data its schema has already checked; the selector is the only shape check
ComplyRoll runs, so it is stricter. The resolver does not check how a class key is spelled or
that `applicable` is a boolean, lets a null in a class entry replace the inherited value, and
lets a resolved rule carry a single number and a range together. The selector refuses each, as
item 4 says.
It also reads less in two places. An entry's `name` is not read, as item 1 says. And upstream
lets a certification type (`20x` or `rev5`) declare subsets of its own under `info`, whose
class lists add to the shared ones for the rules in that type's scope. Other rule families do
so in both the bundled dataset and the one at `43e916b3`; VDR and VER, the two the selector
reads, do not. The selector does not read such a definition: a dataset that declares one under
VDR or VER for the profile's type is refused, whether or not a rule uses it, since the shared
list alone could select too little. The type's entry under `info` and its `subsets` must each
be an object where present; an empty `subsets` declares nothing and is read past.

On the bundled pin nothing moves. No rule there carries both content of its own and class
entries, and none carries `applicable`, so every selected rule, value, and deadline is
unchanged, `not_applicable` is empty for Class B and Class C, and no golden changes.

Adopting commit `43e916b3` is a separate change with its own amendment. What a coverage or
reporting clock does when its rule is not applicable to the class is decided there. Until then
a caller that asks for a not-applicable rule gets the error an unselected rule gives.

## Amendment 2026-12-06: re-pin to release CR26.v33

The bundle now pins `FedRAMP/rules` commit `43e916b3ad2c2a82b1bc682df894ec10de25f195`, which
FedRAMP published as release `CR26.v33` on 2026-12-03: dataset version `33`, baseline `CR26`,
last updated 2026-12-03, SHA-256
`f3f4efc9a25ce2610e6a5469c43b7ee77afb8029601272f01a688b89f83e8de4`, and the schema at that
commit, SHA-256 `0278f88e77ad8cecc1b80d7e4b93db86263a46feae474c49ad7e28db3bef20bc`. It is one
upstream commit past the earlier pin. Both files were fetched from that commit when this change
was built and matched to upstream's Git blob identifiers before the dataset was bundled.
Nothing in ComplyRoll reads the schema file, and the manifest's `schema_sha256` is checked for
its format only, so that fetch is the only check the schema digest gets.

What did not move, for the two classes ComplyRoll selects:

- Within the VDR and VER documents no rule was added or removed (18 and 23).
- The selector picks the same 36 rules for Class B and the same 36 for Class C, and no scope,
  subset, name, force, timeframe, or PAIN matrix entry differs between the two pins. The policy
  golden's only changed lines are its three source values.
- `SelectedPolicy.not_applicable` is empty for both classes.

What moved:

- The shape the amendment of 2026-12-05 describes. Shared fields sit on the rule, a class entry
  carries what differs, and 23 entries carry `applicable` (14 false, 9 true), every one of
  them for class `a`.
- Both VDR subsets now list Class A beside Classes B, C, and D; the five VER subsets list B, C,
  and D as before. Nothing follows from it for Class B or Class C.
- Ten selected statements changed wording. Nine dropped the words that named the class, so
  that "Providers with Class B Certifications SHOULD" now reads "Providers SHOULD":
  `VDR-TFR-MVX`, `-PCD`, `-PDD`, `-PSD`, `-PVR`, and `VER-TFR-EVU`, `-IRI`, `-MRH`, `-NRI`.
  `VER-RPT-PER` gained the word "responsibly". No report prints a statement.
- Fields the selector does not read: `terms` on `VER-RPT-PER`, `artifacts` on `VER-TFR-MRH`,
  and `updated` entries.
- The header. `info.default_artifacts` is gone. `info.meta` is new and states the baseline
  (`CR26`) and the classes each certification type covers (`20x`: `a`, `b`, `c`). The
  selector reads neither; the loader reads the baseline, as below.
- The schema adds `info.meta` and the definitions `class_content`, `effective_rule_content`,
  and `profile_classes`, and drops `ksi_indicator_level`. Its class-entry definition,
  `frr_requirement_level`, gains `applicable` and the two range fields, no longer requires
  `force` and `statement`, and no longer ties `timeframe_type` and `timeframe_num` to each other.
- The dataset is 740,136 bytes, about 723 KiB, where the Consequences above say roughly 555 KiB.

**The release name.** Upstream now records the baseline and a two-digit version separately and
names a release by both, `CR26.v33`. The version alone could repeat under a later baseline, so
the baseline is pinned beside it:

- The manifest gains `dataset_baseline`. The loader compares it with the dataset's
  `info.meta.baseline` as it compares the version, and refuses a difference with a
  `PolicySourceIntegrityError`. A manifest with no `dataset_baseline` pins a dataset that
  states none, as the earlier pin stated none; either side stating a baseline the other lacks
  is a difference.
- Absent is not null. An `info.meta` that is not an object, or a baseline that is not
  non-blank text, is a malformed dataset and is refused; it is never read as "states none".
  The same holds for a null or blank `dataset_baseline` in a manifest.
- `PolicyProvenance` carries the baseline. The `rulesSource` block of every report, and the change
  block's `provenance`, gain `datasetBaseline` (`CR26`) beside `datasetVersion`, which keeps its key
  and its meaning and now holds `33`. The Markdown provenance line reads "release CR26.v33" where it
  read "version" and the version. With no baseline the key is absent and the line reads as it did.
  The detection request that `complyroll changes pending` writes takes its `provenance` from
  the same place and gains the key too; its `schemaVersion` stays 1, since the key is additive.

**One more refusal.** A rule left after inheritance with a timeframe range
(`timeframe_num_min`, `timeframe_num_max`) and no unit and no single number is refused as
half a timeframe. It was read as a rule with no timeframe, which leaves a rule with no clock
where the dataset wrote part of one. Neither pin holds such a rule. The upstream source schema
at this commit does not forbid the shape; upstream's validator does, on the resolved rule. A
null bound on the rule itself is read as absent, as a null number is.

**What a clock does when its rule is not applicable is not decided here.** The amendment of
2026-12-05 left that question to this change for the coverage and reporting clocks. The change
clock, which reads `VDR-CSO-DAC`, stands in the same place and is deferred with them. On this pin
the question has no input: every `applicable` marker is for Class A, and ComplyRoll selects Class B
and Class C only. Building an answer now would add a report state that no real input produces. It is
deferred to the change that makes Class A selectable, and a test on the bundled dataset fails the
day a pin marks any VDR or VER rule for a supported class. Those are the two documents the selector
reads; a marker in another rule family is not watched. That change will meet more than the coverage
clock:

- `VDR-TFR-NMV` (the coverage clock for resources that are not machine-based) and
  `VDR-CSO-DAC` (the change clock) are both not applicable to Class A in this release, as are
  `VDR-CSO-ADT` and `VDR-CSO-DFR`.
- The five VER subsets list only Classes B, C, and D, so `VER-TFR-EVU` and `VER-TFR-MAV`, two
  of the three required operational rules, are not selected for Class A at all, and the Class
  A entry of `VDR-TFR-PVR` carries no PAIN matrix.

Until then nothing changes in what stops a run. A class left without one of the three required
operational rules (`VDR-TFR-PVR`, `VER-TFR-EVU`, `VER-TFR-MAV`) is refused by the selector with
a `PolicyDataError`, before any report is compiled. A selected policy that lacks a rule one
feature reads stops only a run that uses that feature: `coverage_rule_unavailable` with an
inventory; `change_rule_unavailable` with a change file, even one that lists no change, or with
a store that holds recorded changes; `kev_rule_unavailable` with a KEV catalog; and
`reporting_rule_unavailable` with a reporting log.

ComplyRoll still does not accept PAIN N0 (amendment 2026-11-29); no `pain_timeframes` matrix
in this release has a key `0`.
