# ******************************************************************************
# *Title: Policy Release Tests*
# *Author: Kyle Versluis*
# *Description: The release baseline a rules dataset states, pinned and shown.*
# ******************************************************************************
"""Tests for the dataset baseline and release name (ADR 0005 amendment 2026-12-06)."""

# *--- Imports ---*

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from complyroll.policy import (
    CertificationClass,
    CertificationProfile,
    RuleSourceManifest,
    RuleSourceSnapshot,
    load_bundled_policy,
    load_bundled_rule_source_manifest,
    load_bundled_rule_source_snapshot,
    load_rule_source_snapshot,
    select_policy,
)
from complyroll.policy.source import PolicySourceError, PolicySourceIntegrityError
from complyroll.reports.model import rules_baseline_entry

# *--- Helpers ---*

# Passed for "leave the bundled manifest's baseline as it is".
BUNDLED = object()


def load(
    edit: Callable[[dict[str, Any]], None], *, manifest_baseline: Any = BUNDLED
) -> RuleSourceSnapshot:
    """Load the bundled dataset after `edit`, under a manifest that pins those bytes."""

    data = load_bundled_rule_source_snapshot().data
    edit(data)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "rules.json"
        path.write_bytes(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
        manifest = replace(
            load_bundled_rule_source_manifest(),
            dataset_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        if manifest_baseline is not BUNDLED:
            manifest = replace(manifest, dataset_baseline=manifest_baseline)
        return load_rule_source_snapshot(path, manifest)


def unchanged(data: dict[str, Any]) -> None:
    """Leave the bundled dataset as it is."""


def without_meta(data: dict[str, Any]) -> None:
    del data["info"]["meta"]


def without_baseline(data: dict[str, Any]) -> None:
    del data["info"]["meta"]["baseline"]


def padded_baseline(data: dict[str, Any]) -> None:
    data["info"]["meta"]["baseline"] = "CR26 "


# *--- Tests ---*


class ManifestBaselineTests(unittest.TestCase):
    def test_the_bundled_pin_names_its_release(self) -> None:
        manifest = load_bundled_rule_source_manifest()

        self.assertEqual(manifest.dataset_baseline, "CR26")
        self.assertEqual(manifest.dataset_version, "33")
        for class_name in CertificationClass:
            with self.subTest(certification_class=class_name.value):
                provenance = load_bundled_policy(CertificationProfile(class_name)).provenance

                self.assertEqual(provenance.dataset_baseline, "CR26")
                self.assertEqual(provenance.dataset_release, "CR26.v33")
                self.assertEqual(rules_baseline_entry(provenance), {"datasetBaseline": "CR26"})

    def test_a_manifest_keeps_its_baseline_through_a_round_trip(self) -> None:
        manifest = load_bundled_rule_source_manifest()

        self.assertEqual(manifest.to_dict()["dataset_baseline"], "CR26")
        self.assertEqual(RuleSourceManifest.from_dict(manifest.to_dict()), manifest)

        # The text is kept as written, so the comparison at load is exact.
        padded: dict[str, Any] = {**manifest.to_dict(), "dataset_baseline": " CR26 "}

        self.assertEqual(RuleSourceManifest.from_dict(padded).dataset_baseline, " CR26 ")

    def test_a_manifest_with_no_baseline_states_none(self) -> None:
        value = load_bundled_rule_source_manifest().to_dict()
        del value["dataset_baseline"]

        manifest = RuleSourceManifest.from_dict(value)

        self.assertIsNone(manifest.dataset_baseline)
        self.assertNotIn("dataset_baseline", manifest.to_dict())

    def test_a_manifest_baseline_that_is_null_or_blank_is_refused(self) -> None:
        for baseline in (None, "", "   ", 26):
            with self.subTest(baseline=baseline):
                value: dict[str, Any] = dict(load_bundled_rule_source_manifest().to_dict())
                value["dataset_baseline"] = baseline

                with self.assertRaisesRegex(ValueError, "dataset_baseline"):
                    RuleSourceManifest.from_dict(value)


class StatedBaselineTests(unittest.TestCase):
    def test_the_dataset_and_the_manifest_must_state_the_same_baseline(self) -> None:
        for label, edit, manifest_baseline in (
            ("manifest states none", unchanged, None),
            ("manifest states another", unchanged, "CR27"),
            ("dataset has no meta", without_meta, "CR26"),
            ("dataset has no baseline", without_baseline, "CR26"),
            ("manifest pads its baseline", unchanged, " CR26"),
            ("dataset pads its baseline", padded_baseline, "CR26"),
        ):
            with self.subTest(case=label):
                with self.assertRaisesRegex(
                    PolicySourceIntegrityError,
                    "^rule-source baseline does not match the pinned manifest$",
                ):
                    load(edit, manifest_baseline=manifest_baseline)

    def test_a_dataset_that_states_no_baseline_loads_and_has_no_release_name(self) -> None:
        for label, edit in (("no meta", without_meta), ("no baseline", without_baseline)):
            with self.subTest(dataset=label):
                snapshot = load(edit, manifest_baseline=None)
                provenance = select_policy(
                    snapshot, CertificationProfile(CertificationClass.B)
                ).provenance

                self.assertIsNone(provenance.dataset_baseline)
                self.assertIsNone(provenance.dataset_release)
                self.assertEqual(rules_baseline_entry(provenance), {})

    def test_a_malformed_baseline_is_never_read_as_none(self) -> None:
        # Absent is not null: under a manifest that states none, each of these would otherwise
        # load as a dataset with no baseline.
        for meta in (None, [], "CR26", 0, False):
            with self.subTest(meta=meta):

                def set_meta(data: dict[str, Any], meta: Any = meta) -> None:
                    data["info"]["meta"] = meta

                with self.assertRaisesRegex(
                    PolicySourceError, r"^rule source info\.meta must be an object$"
                ) as refused:
                    load(set_meta, manifest_baseline=None)
                # Malformed, not mismatched: the base error, never the integrity error.
                self.assertIs(type(refused.exception), PolicySourceError)

        for baseline in (None, "", "   ", 26, ["CR26"]):
            with self.subTest(baseline=baseline):

                def set_baseline(data: dict[str, Any], baseline: Any = baseline) -> None:
                    data["info"]["meta"]["baseline"] = baseline

                with self.assertRaisesRegex(
                    PolicySourceError, r"^rule source info\.meta\.baseline must be non-blank text$"
                ) as refused:
                    load(set_baseline, manifest_baseline=None)
                self.assertIs(type(refused.exception), PolicySourceError)


if __name__ == "__main__":
    unittest.main()
