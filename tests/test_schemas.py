from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from urllib.parse import urldefrag

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from complyroll.policy import source as policy_source
from complyroll.policy.source import PolicySourceError
from complyroll.reports import ReportInputError
from complyroll.reports import evaluations as evaluations_module
from complyroll.schemas import (
    COMMON_DEFINITIONS_NAME,
    ReportDocumentError,
    ReportSchema,
    ReportSchemaValidationError,
    SchemaDefinitionError,
    SchemaIntegrityError,
    SchemaManifestEntry,
    SchemaResolutionError,
    SchemaSourceError,
    load_bundled_schema_bundle,
    load_bundled_schema_manifest,
    load_schema_bundle,
    validate_bundled_report,
    validate_bundled_report_bytes,
    validate_report,
)
from complyroll.schemas import source as schema_source
from complyroll.schemas import validation as validation_module
from complyroll.store.sqlite import SHOWN_LIMIT

TEST_ROOT = Path(__file__).parent
GOLDEN = TEST_ROOT / "golden" / "ver-schema-examples.json"
COMPILED_GOLDENS = (
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-fixtures.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-sarif.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-hdf.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-cyclonedx.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-ocsf.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-coverage.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-coverage-timed.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-cyclonedx-coverage.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-ocsf-coverage.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-changes.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-changes-replay.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-changes-timed.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-coverage-gaps.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-change-gaps.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-failed.json"),
    (ReportSchema.VULNERABILITY_DETAIL, TEST_ROOT / "golden" / "vdt-recurrence-warning.json"),
    (
        ReportSchema.VULNERABILITY_DETAIL,
        TEST_ROOT / "golden" / "vdt-planned-reduction-warning.json",
    ),
    (ReportSchema.ACCEPTED_VULNERABILITY, TEST_ROOT / "golden" / "avi-fixtures.json"),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-failed.json"),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-coverage-gaps.json"),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-response-gaps.json"),
    (
        ReportSchema.HISTORICAL_ACTIVITY,
        TEST_ROOT / "golden" / "historical-planned-response.json",
    ),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-cyclonedx.json"),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-ocsf.json"),
    (ReportSchema.HISTORICAL_ACTIVITY, TEST_ROOT / "golden" / "historical-fixtures.json"),
)
SCHEMA_COMMIT = "8fe79fa5bb1b3ac6d5d5f636f4032cc5c56ea59c"


class SchemaSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_bundled_schema_bundle()

    def test_manifest_pins_the_official_schema_repository_and_versions(self) -> None:
        manifest = load_bundled_schema_manifest()

        self.assertEqual(manifest.repository, "https://github.com/FedRAMP/schemas")
        self.assertEqual(manifest.commit, SCHEMA_COMMIT)
        self.assertEqual(
            {entry.name: entry.version for entry in manifest.schemas},
            {
                COMMON_DEFINITIONS_NAME: "0.4.2",
                ReportSchema.VULNERABILITY_DETAIL.value: "0.1.1",
                ReportSchema.ACCEPTED_VULNERABILITY.value: "0.1.1",
                ReportSchema.HISTORICAL_ACTIVITY.value: "0.1.1",
            },
        )

    def test_bundle_verifies_all_digests_metadata_and_references(self) -> None:
        self.assertEqual(len(self.bundle.documents), 4)
        for document in self.bundle.documents:
            self.assertEqual(document.content_sha256, document.entry.sha256)
            self.assertEqual(document.schema["$id"], document.entry.schema_id)
            self.assertEqual(document.schema["$schemaVersion"], document.entry.version)

    def test_definitions_are_found_by_reference_not_by_manifest_name(self) -> None:
        # Swap two manifest names: the definitions a report schema resolves into must
        # still be the document its `$ref`s point at, whatever the manifest calls it.
        swap = {
            COMMON_DEFINITIONS_NAME: ReportSchema.HISTORICAL_ACTIVITY.value,
            ReportSchema.HISTORICAL_ACTIVITY.value: COMMON_DEFINITIONS_NAME,
        }
        renamed = replace(
            self.bundle,
            documents=tuple(
                replace(document, entry=replace(document.entry, name=swap[document.entry.name]))
                if document.entry.name in swap
                else document
                for document in self.bundle.documents
            ),
        )
        definitions = self.bundle.document(COMMON_DEFINITIONS_NAME)
        for kind in (ReportSchema.VULNERABILITY_DETAIL, ReportSchema.ACCEPTED_VULNERABILITY):
            with self.subTest(kind=kind.value):
                found = renamed.definitions_of(kind.value)
                self.assertEqual(found.entry.schema_id, definitions.entry.schema_id)
                self.assertEqual(found.content_sha256, definitions.content_sha256)
                result = validate_report(renamed, kind, {})
                self.assertEqual(result.definitions.schema_id, definitions.entry.schema_id)
                self.assertEqual(result.definitions.schema_sha256, definitions.content_sha256)

    def test_a_schema_that_resolves_into_no_other_document_is_refused(self) -> None:
        with self.assertRaisesRegex(SchemaDefinitionError, "resolves into 0 other documents"):
            self.bundle.definitions_of(COMMON_DEFINITIONS_NAME)

    def test_the_named_definitions_are_what_the_validator_fetches_for_every_golden(
        self,
    ) -> None:
        # The proof behind the `definitions:` line (ADR 0017 amendment 2026-12-03): the
        # validator starts from a registry holding only the report schema, and every
        # other document it needs is handed over by a recorder. Over the official
        # examples and every report golden on disk (found by prefix, so a new golden
        # joins without an edit), what it fetched must be exactly the document
        # `definitions_of` names.
        by_id = {
            document.entry.schema_id: DRAFT202012.create_resource(document.schema)
            for document in self.bundle.documents
        }
        prefixes = {
            "vdt-": ReportSchema.VULNERABILITY_DETAIL,
            "avi-": ReportSchema.ACCEPTED_VULNERABILITY,
            "historical-": ReportSchema.HISTORICAL_ACTIVITY,
        }
        examples = json.loads(GOLDEN.read_text(encoding="utf-8"))
        instances = [(kind, kind.value, examples[kind.value]) for kind in ReportSchema]
        for path in sorted((TEST_ROOT / "golden").glob("*.json")):
            for prefix, kind in prefixes.items():
                if path.name.startswith(prefix):
                    instances.append(
                        (kind, path.name, json.loads(path.read_text(encoding="utf-8")))
                    )
        self.assertGreaterEqual(len(instances), 3 + len(COMPILED_GOLDENS))
        for kind, label, instance in instances:
            with self.subTest(golden=label):
                fetched: set[str] = set()

                def record(uri: str, fetched: set[str] = fetched) -> Resource[object]:
                    target = urldefrag(uri).url
                    fetched.add(target)
                    return by_id[target]

                document = self.bundle.document(kind.value)
                registry = Registry(retrieve=record).with_resource(  # type: ignore[call-arg]
                    document.entry.schema_id, DRAFT202012.create_resource(document.schema)
                )
                validator = Draft202012Validator(
                    document.schema,
                    registry=registry,
                    format_checker=Draft202012Validator.FORMAT_CHECKER,
                )
                self.assertEqual(list(validator.iter_errors(instance)), [])
                self.assertEqual(fetched, {self.bundle.definitions_of(kind.value).entry.schema_id})

    def _synthetic(self, schemas: dict[str, dict[str, object]]) -> schema_source.SchemaBundle:
        # Only the parts `definitions_of` reads: names, `$id`s and schema text.
        template = self.bundle.documents[0]
        documents = tuple(
            replace(
                template,
                entry=replace(template.entry, name=name, schema_id=str(schema["$id"])),
                _content=json.dumps(schema).encode("utf-8"),
            )
            for name, schema in schemas.items()
        )
        return replace(self.bundle, documents=documents)

    def test_a_schema_that_resolves_into_two_documents_is_refused(self) -> None:
        bundle = self._synthetic(
            {
                "root": {
                    "$id": "https://example.invalid/root.json",
                    "properties": {
                        "a": {"$ref": "a.json#/$defs/x"},
                        "b": {"$ref": "https://example.invalid/b.json"},
                    },
                },
                "a": {"$id": "https://example.invalid/a.json"},
                "b": {"$id": "https://example.invalid/b.json"},
            }
        )
        with self.assertRaisesRegex(SchemaDefinitionError, "resolves into 2 other documents"):
            bundle.definitions_of("root")

    def test_definitions_are_followed_through_the_documents_they_reach(self) -> None:
        schemas: dict[str, dict[str, object]] = {
            "root": {"$id": "https://example.invalid/root.json", "$ref": "a.json"},
            "a": {"$id": "https://example.invalid/a.json", "$ref": "b.json#/$defs/y"},
            "b": {"$id": "https://example.invalid/b.json", "$ref": "#/$defs/z"},
        }
        with self.assertRaisesRegex(SchemaDefinitionError, "resolves into 2 other documents"):
            self._synthetic(schemas).definitions_of("root")
        # A cycle back to the root stops the walk; the one document reached is named.
        schemas["a"] = {"$id": "https://example.invalid/a.json", "$ref": "root.json"}
        del schemas["b"]
        found = self._synthetic(schemas).definitions_of("root")
        self.assertEqual(found.entry.schema_id, "https://example.invalid/a.json")

    def test_a_reference_the_bundle_lacks_is_refused(self) -> None:
        bundle = self._synthetic(
            {"root": {"$id": "https://example.invalid/root.json", "$ref": "missing.json"}}
        )
        with self.assertRaisesRegex(SchemaResolutionError, "missing.json"):
            bundle.definitions_of("root")

    def test_schema_objects_are_defensively_reparsed(self) -> None:
        document = self.bundle.document(COMMON_DEFINITIONS_NAME)
        changed = document.schema
        changed["$schemaVersion"] = "caller mutation"

        self.assertEqual(document.schema["$schemaVersion"], document.entry.version)

    def test_manifest_entry_rejects_parent_path_traversal(self) -> None:
        entry = self.bundle.manifest.schemas[0]
        value = {
            "name": entry.name,
            "path": "../outside.json",
            "id": entry.schema_id,
            "version": entry.version,
            "sha256": entry.sha256,
        }

        with self.assertRaisesRegex(ValueError, "repository-relative"):
            SchemaManifestEntry.from_dict(value, 0)

    def test_digest_mismatch_blocks_bundle_loading(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            self._write_bundle(directory)
            target = directory / self.bundle.manifest.schemas[0].path
            target.write_bytes(target.read_bytes() + b"\n")

            with self.assertRaisesRegex(SchemaIntegrityError, "SHA-256"):
                load_schema_bundle(directory, self.bundle.manifest)

    def test_metadata_mismatch_blocks_bundle_loading(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            self._write_bundle(directory)
            entry = self.bundle.manifest.entry(ReportSchema.VULNERABILITY_DETAIL.value)
            value = json.loads((directory / entry.path).read_text(encoding="utf-8"))
            value["$schemaVersion"] = "9.9.9"
            manifest = self._write_changed_schema(directory, entry.name, value)

            with self.assertRaisesRegex(SchemaIntegrityError, "version"):
                load_schema_bundle(directory, manifest)

    def test_invalid_schema_definition_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            self._write_bundle(directory)
            entry = self.bundle.manifest.entry(COMMON_DEFINITIONS_NAME)
            value = json.loads((directory / entry.path).read_text(encoding="utf-8"))
            value["$defs"]["nRating"]["type"] = "not-a-json-schema-type"
            manifest = self._write_changed_schema(directory, entry.name, value)

            with self.assertRaisesRegex(SchemaDefinitionError, "Draft 2020-12"):
                load_schema_bundle(directory, manifest)

    def test_unbundled_reference_fails_without_network_retrieval(self) -> None:
        with tempfile.TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            self._write_bundle(directory)
            entry = self.bundle.manifest.entry(ReportSchema.VULNERABILITY_DETAIL.value)
            value = json.loads((directory / entry.path).read_text(encoding="utf-8"))
            value["properties"]["reportPeriod"]["$ref"] = (
                "https://example.invalid/unbundled-schema.json#/$defs/reportPeriod"
            )
            manifest = self._write_changed_schema(directory, entry.name, value)

            with self.assertRaisesRegex(SchemaResolutionError, "offline-unresolvable"):
                load_schema_bundle(directory, manifest)

    def _write_bundle(self, directory: Path) -> None:
        for document in self.bundle.documents:
            (directory / document.entry.path).write_bytes(document.content)

    def _write_changed_schema(
        self,
        directory: Path,
        name: str,
        value: dict[str, object],
    ):
        entry = self.bundle.manifest.entry(name)
        content = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        (directory / entry.path).write_bytes(content)
        changed_entry = replace(entry, sha256=hashlib.sha256(content).hexdigest())
        schemas = tuple(
            changed_entry if current.name == name else current
            for current in self.bundle.manifest.schemas
        )
        return replace(self.bundle.manifest, schemas=schemas)


class ReportValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_bundled_schema_bundle()
        cls.examples = json.loads(GOLDEN.read_text(encoding="utf-8"))

    def test_all_golden_ver_documents_are_valid(self) -> None:
        for report_schema in ReportSchema:
            with self.subTest(schema=report_schema.value):
                result = validate_report(
                    self.bundle,
                    report_schema,
                    self.examples[report_schema.value],
                )
                self.assertTrue(result.is_valid)
                self.assertEqual(result.issues, ())
                self.assertEqual(result.provenance.commit, SCHEMA_COMMIT)
                self.assertEqual(
                    result.provenance.schema_sha256,
                    self.bundle.document(report_schema.value).content_sha256,
                )

    def test_the_golden_exercises_the_common_definitions_0_3_0_additions(self) -> None:
        """The golden must keep covering `Remediated` and `painReductionEvents` (ADR 0009)."""

        vulnerabilities = self.examples[ReportSchema.VULNERABILITY_DETAIL.value]["vulnerabilities"]

        self.assertIn("Remediated", {item.get("finalDisposition") for item in vulnerabilities})
        self.assertTrue(any("painReductionEvents" in item for item in vulnerabilities))

    def test_an_unknown_disposition_is_still_refused(self) -> None:
        instance = copy.deepcopy(self.examples[ReportSchema.VULNERABILITY_DETAIL.value])
        instance["vulnerabilities"][0]["finalDisposition"] = "Closed"

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual(
            [(issue.validator, issue.instance_pointer) for issue in result.issues],
            [("enum", "/vulnerabilities/0/finalDisposition")],
        )

    def test_a_malformed_reduction_event_is_refused_in_the_official_slot(self) -> None:
        """Before 0.3.0 the key was an unchecked extra property; now its items are checked."""

        instance = copy.deepcopy(self.examples[ReportSchema.VULNERABILITY_DETAIL.value])
        index = next(
            position
            for position, item in enumerate(instance["vulnerabilities"])
            if "painReductionEvents" in item
        )
        instance["vulnerabilities"][index]["painReductionEvents"][0]["rating"] = 6

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual(
            [(issue.validator, issue.instance_pointer) for issue in result.issues],
            [("enum", f"/vulnerabilities/{index}/painReductionEvents/0/rating")],
        )

    def test_a_rating_of_zero_is_valid_since_common_definitions_0_4_1(self) -> None:
        """PAIN N0 joined the official rating enumeration in 0.4.1; the compiler emits none."""

        instance = copy.deepcopy(self.examples[ReportSchema.VULNERABILITY_DETAIL.value])
        index = next(
            position
            for position, item in enumerate(instance["vulnerabilities"])
            if "painReductionEvents" in item and "projectedNextReduction" in item
        )
        vulnerability = instance["vulnerabilities"][index]
        vulnerability["currentRating"] = 0
        vulnerability["painReductionEvents"][0]["rating"] = 0
        vulnerability["projectedNextReduction"]["targetRating"] = 0

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertTrue(result.is_valid)
        self.assertEqual(result.issues, ())

    def test_official_schema_allows_provider_extensions(self) -> None:
        result = validate_bundled_report(
            ReportSchema.VULNERABILITY_DETAIL,
            self.examples[ReportSchema.VULNERABILITY_DETAIL.value],
        )

        self.assertTrue(result.is_valid)

    def test_nested_errors_have_actionable_json_pointers(self) -> None:
        instance = copy.deepcopy(self.examples[ReportSchema.VULNERABILITY_DETAIL.value])
        vulnerability = instance["vulnerabilities"][0]
        del vulnerability["detection"]["detectionSource"]
        vulnerability["currentRating"] = 6

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual(
            {issue.instance_pointer for issue in result.issues},
            {
                "/vulnerabilities/0/currentRating",
                "/vulnerabilities/0/detection",
            },
        )
        self.assertEqual({issue.validator for issue in result.issues}, {"enum", "required"})

    def test_uri_and_datetime_formats_are_enforced(self) -> None:
        instance = copy.deepcopy(self.examples[ReportSchema.VULNERABILITY_DETAIL.value])
        instance["certificationPackageOverviewUri"] = "not a URI"
        instance["vulnerabilities"][0]["detection"]["detectedAt"] = "August 20"

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertEqual(len(result.issues), 2)
        self.assertEqual({issue.validator for issue in result.issues}, {"format"})

    def test_invalid_result_can_raise_one_domain_error(self) -> None:
        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, {})

        with self.assertRaisesRegex(
            ReportSchemaValidationError,
            "vulnerability-detail schema validation",
        ):
            result.raise_for_errors()

    def test_raw_report_json_rejects_duplicate_keys(self) -> None:
        content = b'{"vulnerabilities":[],"vulnerabilities":[]}'

        with self.assertRaisesRegex(ReportDocumentError, "duplicate JSON object key"):
            validate_bundled_report_bytes(ReportSchema.VULNERABILITY_DETAIL, content)


class CompiledGoldenValidationTests(unittest.TestCase):
    """The compiler's own goldens satisfy the official schemas.

    `ver-schema-examples.json` holds hand-written examples; the compiled goldens in
    `COMPILED_GOLDENS` are what ComplyRoll emits (eleven VDT goldens, from STIG
    artifacts, SARIF logs, HDF documents, CycloneDX SBOMs, an inventory's coverage over
    untimed and timed evidence and over CycloneDX SBOMs, declared changes over both
    coverage runs, its recorded coverage gaps and
    detection process failures, plus the AVI golden
    and four historical goldens),
    so validating each against its own schema here ties the projections to the schemas
    without going through the report compiler. The historical goldens with failures, with
    gaps and from CycloneDX SBOMs sit before the plain one so `by_schema` still resolves to
    `historical-fixtures.json`, and the coverage VDT goldens sit before `vdt-failed.json`,
    which `by_schema` resolved to before them.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_bundled_schema_bundle()
        cls.goldens = tuple(
            (report_schema, path.name, json.loads(path.read_text(encoding="utf-8")))
            for report_schema, path in COMPILED_GOLDENS
        )
        cls.by_schema = {report_schema: instance for report_schema, _, instance in cls.goldens}

    def test_the_compiled_goldens_are_valid_against_their_own_schemas(self) -> None:
        for report_schema, name, instance in self.goldens:
            with self.subTest(golden=name, schema=report_schema.value):
                result = validate_report(self.bundle, report_schema, instance)

                self.assertTrue(result.is_valid)
                self.assertEqual(result.issues, ())
                self.assertEqual(
                    instance["x-complyroll"]["schemaSource"]["sha256"],
                    result.provenance.schema_sha256,
                )

    def test_every_golden_with_detection_failures_is_validated_here(self) -> None:
        with_failures: set[str] = set()
        for path in sorted((TEST_ROOT / "golden").glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            extension = document.get("x-complyroll") if isinstance(document, dict) else None
            if isinstance(extension, dict) and "detectionFailures" in extension:
                with_failures.add(path.name)

        self.assertEqual(with_failures, {"historical-failed.json", "vdt-failed.json"})
        self.assertLessEqual(with_failures, {name for _, name, _ in self.goldens})

    def test_every_golden_with_recorded_coverage_gaps_is_validated_here(self) -> None:
        # A gap-aware run is the one whose coverage windows carry `recorded` (ADR 0015).
        with_gaps: set[str] = set()
        for path in sorted((TEST_ROOT / "golden").glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            extension = document.get("x-complyroll") if isinstance(document, dict) else None
            coverage = extension.get("coverage") if isinstance(extension, dict) else None
            windows = coverage.get("windows", ()) if isinstance(coverage, dict) else ()
            if any("recorded" in window for window in windows):
                with_gaps.add(path.name)

        self.assertEqual(with_gaps, {"historical-coverage-gaps.json", "vdt-coverage-gaps.json"})
        self.assertLessEqual(
            with_gaps | {"vdt-coverage.json"}, {name for _, name, _ in self.goldens}
        )

    def test_every_golden_with_recorded_change_gaps_is_validated_here(self) -> None:
        # A change-gap-aware run is the one whose obligation rows carry `recorded` (ADR 0018).
        with_gaps: set[str] = set()
        for path in sorted((TEST_ROOT / "golden").glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            extension = document.get("x-complyroll") if isinstance(document, dict) else None
            changes = extension.get("changes") if isinstance(extension, dict) else None
            rows = changes.get("obligations", ()) if isinstance(changes, dict) else ()
            if any("recorded" in row for row in rows):
                with_gaps.add(path.name)

        self.assertEqual(with_gaps, {"vdt-change-gaps.json"})
        self.assertLessEqual(
            with_gaps | {"vdt-changes-timed.json"}, {name for _, name, _ in self.goldens}
        )

    def test_every_golden_with_a_coverage_block_is_validated_here(self) -> None:
        with_coverage: set[str] = set()
        for path in sorted((TEST_ROOT / "golden").glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            extension = document.get("x-complyroll") if isinstance(document, dict) else None
            if isinstance(extension, dict) and "coverage" in extension:
                with_coverage.add(path.name)

        self.assertEqual(
            with_coverage,
            {
                "historical-coverage-gaps.json",
                "vdt-change-gaps.json",
                "vdt-changes-replay.json",
                "vdt-changes-timed.json",
                "vdt-changes.json",
                "vdt-coverage-gaps.json",
                "vdt-coverage-timed.json",
                "vdt-coverage.json",
                "vdt-cyclonedx-coverage.json",
                "vdt-ocsf-coverage.json",
            },
        )
        self.assertLessEqual(with_coverage, {name for _, name, _ in self.goldens})

    def test_the_avi_golden_is_not_a_vulnerability_detail_report(self) -> None:
        instance = self.by_schema[ReportSchema.ACCEPTED_VULNERABILITY]

        result = validate_report(self.bundle, ReportSchema.VULNERABILITY_DETAIL, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual({issue.validator for issue in result.issues}, {"required"})
        self.assertTrue(any("vulnerabilities" in issue.message for issue in result.issues))

    def test_an_accepted_item_without_a_rationale_is_refused(self) -> None:
        instance = copy.deepcopy(self.by_schema[ReportSchema.ACCEPTED_VULNERABILITY])
        del instance["acceptedVulnerabilities"][0]["acceptanceRationale"]

        result = validate_report(self.bundle, ReportSchema.ACCEPTED_VULNERABILITY, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual(
            [(issue.validator, issue.instance_pointer) for issue in result.issues],
            [("required", "/acceptedVulnerabilities/0")],
        )

    def test_a_snapshot_without_generated_at_is_refused(self) -> None:
        instance = copy.deepcopy(self.by_schema[ReportSchema.HISTORICAL_ACTIVITY])
        del instance["generatedAt"]

        result = validate_report(self.bundle, ReportSchema.HISTORICAL_ACTIVITY, instance)

        self.assertFalse(result.is_valid)
        self.assertEqual(
            [(issue.validator, issue.instance_pointer) for issue in result.issues],
            [("required", "")],
        )
        self.assertIn("generatedAt", result.issues[0].message)


class JsonReaderRefusalTests(unittest.TestCase):
    """The four bounded JSON readers outside the adapters refuse the same inputs alike.

    Each names a duplicate key as a bounded repr, so a key cannot forge a terminal line or
    flood one, and each refuses an integer past the interpreter's digit limit as its own
    error rather than as a bare ValueError that reached the CLI as a traceback or as the
    wrong code.
    """

    READERS: tuple[tuple[str, Callable[[bytes], object], type[ValueError]], ...] = (
        ("evaluations file", evaluations_module._parse_json_bounded, ReportInputError),
        ("report", validation_module._parse_report_json, ReportDocumentError),
        ("rule source", policy_source._parse_json_bounded, PolicySourceError),
        ("schema content", schema_source._parse_json_bounded, SchemaSourceError),
    )

    def setUp(self) -> None:
        # Sized against the default digit limit, not whatever PYTHONINTMAXSTRDIGITS set.
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)

    def refusal(self, reader: Callable[[bytes], object], error: type[ValueError], content: bytes):
        with self.assertRaises(error) as caught:
            reader(content)
        # Exactly the reader's own error: a bare ValueError is what the CLI mis-coded.
        self.assertIs(type(caught.exception), error)
        return str(caught.exception)

    def test_a_duplicate_key_is_quoted_so_no_line_is_forged(self) -> None:
        key = b'"a\\nerror: forged: x\\u2028\\u001b[2J"'
        content = b"{" + key + b": 1, " + key + b": 2}"
        for name, reader, error in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(reader, error, content)
                self.assertEqual(
                    message,
                    "duplicate JSON object key is prohibited: "
                    "'a\\nerror: forged: x\\u2028\\x1b[2J'",
                )

    def test_a_short_duplicate_key_is_quoted_whole(self) -> None:
        for name, reader, error in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(
                    reader, error, b'{"vulnerabilities": 1, "vulnerabilities": 2}'
                )
                self.assertEqual(
                    message, "duplicate JSON object key is prohibited: 'vulnerabilities'"
                )

    def test_a_long_duplicate_key_is_cut_and_counted(self) -> None:
        key = b"k" * 5000
        content = b'{"' + key + b'": 1, "' + key + b'": 2}'
        for name, reader, error in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(reader, error, content)
                self.assertEqual(
                    message,
                    "duplicate JSON object key is prohibited: "
                    f"'{'k' * (SHOWN_LIMIT - 1)}... (5002 characters)",
                )

    def test_an_integer_past_the_digit_limit_is_refused_as_the_readers_error(self) -> None:
        limit = sys.int_info.default_max_str_digits
        content = b'{"n": ' + b"9" * (limit + 1) + b"}"
        for name, reader, error in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(reader, error, content)
                self.assertEqual(message, f"{name} contains an integer longer than {limit} digits")

    def test_an_integer_at_the_digit_limit_still_reads(self) -> None:
        limit = sys.int_info.default_max_str_digits
        content = b'{"n": ' + b"9" * limit + b"}"
        for name, reader, _error in self.READERS:
            with self.subTest(reader=name):
                self.assertEqual(reader(content), {"n": int("9" * limit)})


class JsonReaderBoundTests(unittest.TestCase):
    """Each of the four readers keeps its own subject, error type and bounds (CL-70).

    The four share one parser. These pin every refusal it words, byte for byte, with the
    bounds each reader set, so sharing it changes no message, no bound and no error type.
    """

    #: Name, reader, error, value bound, depth bound, and whether a lone surrogate is refused.
    READERS: tuple[tuple[str, Callable[[bytes], object], type[ValueError], int, int, bool], ...] = (
        (
            "evaluations file",
            evaluations_module._parse_json_bounded,
            ReportInputError,
            evaluations_module.MAX_EVALUATIONS_VALUES,
            evaluations_module.MAX_EVALUATIONS_DEPTH,
            True,
        ),
        (
            "report",
            validation_module._parse_report_json,
            ReportDocumentError,
            validation_module.MAX_REPORT_VALUES,
            validation_module.MAX_REPORT_DEPTH,
            False,
        ),
        (
            "rule source",
            policy_source._parse_json_bounded,
            PolicySourceError,
            policy_source.MAX_RULE_SOURCE_VALUES,
            policy_source.MAX_RULE_SOURCE_DEPTH,
            False,
        ),
        (
            "schema content",
            schema_source._parse_json_bounded,
            SchemaSourceError,
            schema_source.MAX_SCHEMA_VALUES,
            schema_source.MAX_SCHEMA_DEPTH,
            False,
        ),
    )

    def refusal(self, reader: Callable[[bytes], object], error: type[ValueError], content: bytes):
        with self.assertRaises(error) as caught:
            reader(content)
        self.assertIs(type(caught.exception), error)
        return str(caught.exception)

    def test_the_bounds_are_the_readers_own(self) -> None:
        self.assertEqual(
            [(name, values, depth) for name, _, _, values, depth, _ in self.READERS],
            [
                ("evaluations file", 200_000, 64),
                ("report", 500_000, 128),
                ("rule source", 500_000, 128),
                ("schema content", 100_000, 128),
            ],
        )

    def test_a_nonstandard_constant_is_refused(self) -> None:
        for name, reader, error, *_ in self.READERS:
            for constant in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(reader=name, constant=constant):
                    message = self.refusal(reader, error, b'{"n": ' + constant.encode() + b"}")
                    expected = f"non-standard JSON constant is prohibited: {constant}"
                    self.assertEqual(message, expected)

    def test_text_that_is_not_utf8_is_refused(self) -> None:
        for name, reader, error, *_ in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(reader, error, b'{"a": "\xff"}')
                self.assertEqual(message, f"{name} must be UTF-8 JSON")

    def test_malformed_json_carries_the_decoders_words(self) -> None:
        for content in (b'{"a": }', b"[1, 2", b"", b"\xef\xbb\xbf{}"):
            # A byte order mark is malformed here: these readers decode UTF-8, not utf-8-sig.
            with self.assertRaises(json.JSONDecodeError) as decoded:
                json.loads(content.decode("utf-8"))
            for name, reader, error, *_ in self.READERS:
                with self.subTest(reader=name, content=content):
                    message = self.refusal(reader, error, content)
                    expected = f"{name} contains malformed JSON: {decoded.exception}"
                    self.assertEqual(message, expected)

    def test_nesting_past_the_recursion_limit_is_refused(self) -> None:
        content = b"[" * 200_000 + b"]" * 200_000
        for name, reader, error, *_ in self.READERS:
            with self.subTest(reader=name):
                message = self.refusal(reader, error, content)
                self.assertEqual(message, f"{name} exceeds the safe JSON recursion limit")

    def test_values_past_the_bound_are_refused_and_at_it_read(self) -> None:
        for name, reader, error, values, _depth, _surrogates in self.READERS:
            # An array of n zeros is n + 1 values.
            at_bound = b"[" + b",".join([b"0"] * (values - 1)) + b"]"
            past = b"[" + b",".join([b"0"] * values) + b"]"
            with self.subTest(reader=name):
                self.assertEqual(len(reader(at_bound)), values - 1)  # type: ignore[arg-type]
                message = self.refusal(reader, error, past)
                self.assertEqual(message, f"{name} contains more than {values} JSON values")

    def test_nesting_past_the_bound_is_refused_and_at_it_reads(self) -> None:
        for name, reader, error, _values, depth, _surrogates in self.READERS:
            with self.subTest(reader=name):
                reader(b"[" * depth + b"]" * depth)
                message = self.refusal(reader, error, b"[" * (depth + 1) + b"]" * (depth + 1))
                self.assertEqual(message, f"{name} exceeds {depth} levels of JSON nesting")

    def test_object_nesting_past_the_bound_is_refused_and_at_it_reads(self) -> None:
        # Each object counts one level, and so does the object its key holds.
        def nested(levels: int) -> bytes:
            return b'{"a":' * (levels - 1) + b"{}" + b"}" * (levels - 1)

        for name, reader, error, _values, depth, _surrogates in self.READERS:
            with self.subTest(reader=name):
                reader(nested(depth))
                message = self.refusal(reader, error, nested(depth + 1))
                self.assertEqual(message, f"{name} exceeds {depth} levels of JSON nesting")

    def test_one_value_past_both_bounds_is_refused_for_the_value_bound(self) -> None:
        # The walk pops the trailing zeros first, so the chain's deepest array is both the
        # value past the value bound and the level past the depth bound; values are checked
        # first.
        for name, reader, error, values, depth, _surrogates in self.READERS:
            chain = b"[" * depth + b"]" * depth
            content = b"[" + chain + b",0" * (values - depth) + b"]"
            with self.subTest(reader=name):
                message = self.refusal(reader, error, content)
                self.assertEqual(message, f"{name} contains more than {values} JSON values")

    def test_a_lone_surrogate_is_refused_only_by_the_evaluations_reader(self) -> None:
        # The other three read one as 961bc60 read it; sharing the parser keeps that.
        for name, reader, error, _values, _depth, refuses in self.READERS:
            for content, kind, code_point in (
                (b'{"a": ["\\ud800"]}', "string", "D800"),
                (b'{"\\udc00": 1}', "object key", "DC00"),
            ):
                with self.subTest(reader=name, kind=kind):
                    if refuses:
                        message = self.refusal(reader, error, content)
                        self.assertEqual(
                            message,
                            f"{name} contains a lone surrogate code point in a JSON {kind}: "
                            f"U+{code_point}",
                        )
                    else:
                        self.assertEqual(reader(content), json.loads(content))


if __name__ == "__main__":
    unittest.main()
