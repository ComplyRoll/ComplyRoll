# ******************************************************************************
# *Title: Policy Class Variant Tests*
# *Author: Kyle Versluis*
# *Description: Class inheritance and applicability under `varies_by_class`.*
# ******************************************************************************
"""Tests for the two `varies_by_class` shapes the selector reads (ADR 0005 amendment 2026-12-05)."""

# *--- Imports ---*

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from collections.abc import Callable, Iterator
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from typing import Any

from complyroll.models import PainRating
from complyroll.policy import (
    CertificationClass,
    CertificationProfile,
    PolicyDataError,
    PolicyRuleNotFoundError,
    ResponseContext,
    RuleForce,
    RuleSourceSnapshot,
    SelectedPolicy,
    TimeframeUnit,
    load_bundled_policy,
    load_bundled_rule_source_snapshot,
    load_rule_source_snapshot,
    select_policy,
)

# *--- Configuration ---*

# Synthetic identifiers no FedRAMP dataset uses, so no test leans on a real rule's shape.
RULE = "VDR-TFR-ZZ1"
OTHER = "VDR-TFR-ZZ2"
SUBSET = "ZZS"
PROVIDER_REACH = {"types": ["20x"], "paths": ["Program"], "affects": ["Providers"]}
# The fields a class entry may override, the ones the selector reads.
CONTENT_FIELDS = ("force", "statement", "timeframe_type", "timeframe_num", "pain_timeframes")


# *--- Helper Functions ---*


def pinned(data: dict[str, Any]) -> RuleSourceSnapshot:
    """Load `data` as a rules snapshot under a manifest that pins exactly those bytes."""

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "rules.json"
        path.write_bytes(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
        manifest = replace(
            load_bundled_rule_source_snapshot().manifest,
            dataset_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        return load_rule_source_snapshot(path, manifest)


def edited(edit: Callable[[dict[str, Any]], None]) -> RuleSourceSnapshot:
    """Return the bundled dataset after `edit` rewrote a copy of it."""

    data = load_bundled_rule_source_snapshot().data
    edit(data)
    return pinned(data)


def select(snapshot: RuleSourceSnapshot, class_name: str) -> SelectedPolicy:
    return select_policy(snapshot, CertificationProfile(CertificationClass(class_name)))


def rule_of(**fields: Any) -> dict[str, Any]:
    """Build a synthetic rule: a name plus exactly the fields given."""

    return {"name": "Synthetic Rule", **fields}


def plant(
    rules: dict[str, dict[str, Any]],
    *,
    document: str = "VDR",
    scope: str = "all",
    subset: str = "TFR",
    applicability: dict[str, Any] | None = None,
) -> Callable[[dict[str, Any]], None]:
    """Return an edit that adds synthetic rules to a subset, declaring the subset if asked."""

    def edit(data: dict[str, Any]) -> None:
        family = data["FRR"][document]
        if applicability is not None:
            family["info"]["subsets"][subset] = {"applicability": applicability}
        family["data"].setdefault(scope, {}).setdefault(subset, {}).update(copy.deepcopy(rules))

    return edit


def real_rule(data: dict[str, Any], rule_id: str) -> dict[str, Any]:
    """Return the dataset's own rule of that id, wherever its document keeps it."""

    for scoped in data["FRR"][rule_id[:3]]["data"].values():
        for rules in scoped.values():
            if rule_id in rules:
                found: dict[str, Any] = rules[rule_id]
                return found
    raise AssertionError(f"the dataset has no rule {rule_id}")


def matrix(days: int, contexts: tuple[str, ...]) -> dict[str, Any]:
    """Build a PAIN matrix whose every target is `days` days, for the named contexts only."""

    return {
        str(pain): {
            context: {
                "timeframe_type": "days",
                "timeframe_num": days,
                "description": f"synthetic {days} day target",
            }
            for context in contexts
        }
        for pain in range(1, 6)
    }


def varying_rules(data: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield every VDR and VER rule that carries class entries."""

    for document in ("VDR", "VER"):
        for scoped in data["FRR"][document]["data"].values():
            for rules in scoped.values():
                for rule in rules.values():
                    if isinstance(rule.get("varies_by_class"), dict):
                        yield rule


def as_full_copies(data: dict[str, Any]) -> None:
    """Rewrite each varying rule into the older shape: every class entry a full copy.

    The merge is spelled out here on purpose, apart from the selector's, so the two
    shapes are compared through an independent reading of the inheritance rule.
    """

    for rule in varying_rules(data):
        common = {field: rule.pop(field) for field in CONTENT_FIELDS if field in rule}
        entries = rule["varies_by_class"]
        for class_key in sorted(set(entries) | {"b", "c"}):
            entry = entries.get(class_key, {})
            if "applicable" not in entry:
                entries[class_key] = {**common, **entry}


def as_sparse_overrides(data: dict[str, Any]) -> None:
    """Rewrite each varying rule into the newer shape: shared fields hoisted to the rule.

    A field moves up only when the rule does not carry it and every class entry carries
    the same value, so the effective value of every class that has an entry is unchanged.
    An emptied entry is removed, which leaves that class to inherit the whole rule.
    """

    for rule in varying_rules(data):
        entries = rule["varies_by_class"]
        if any("applicable" in entry for entry in entries.values()):
            continue
        for field in CONTENT_FIELDS:
            values = [entry.get(field) for entry in entries.values()]
            if field in rule or values[0] is None or any(value != values[0] for value in values):
                continue
            rule[field] = values[0]
            for entry in entries.values():
                del entry[field]
        for class_key in [key for key, entry in entries.items() if not entry]:
            del entries[class_key]
        if not entries:
            del rule["varies_by_class"]


# *--- Tests ---*


class ClassInheritanceTests(unittest.TestCase):
    """A class entry overrides the rule field by field; what it omits is inherited."""

    def test_a_class_entry_replaces_only_the_fields_it_carries(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        timeframe_type="days",
                        timeframe_num=7,
                        varies_by_class={
                            "b": {"statement": "the Class B statement", "timeframe_num": 3},
                            "c": {"force": "SHOULD", "timeframe_type": "months"},
                        },
                    )
                }
            )
        )

        class_b = select(snapshot, "B").rule(RULE)
        class_c = select(snapshot, "C").rule(RULE)

        self.assertEqual(class_b.force, RuleForce.MUST)
        self.assertEqual(class_b.statement, "the Class B statement")
        assert class_b.timeframe is not None
        self.assertEqual(
            (class_b.timeframe.amount, class_b.timeframe.unit), (Decimal(3), TimeframeUnit.DAYS)
        )
        self.assertEqual(class_c.force, RuleForce.SHOULD)
        self.assertEqual(class_c.statement, "the rule's statement")
        assert class_c.timeframe is not None
        self.assertEqual(
            (class_c.timeframe.amount, class_c.timeframe.unit), (Decimal(7), TimeframeUnit.MONTHS)
        )

    def test_a_class_matrix_replaces_the_rule_matrix_whole(self) -> None:
        every_context = tuple(context.value for context in ResponseContext)
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        pain_timeframes=matrix(30, every_context),
                        varies_by_class={
                            "b": {"pain_timeframes": matrix(5, ("irv_lev",))},
                            "c": {"statement": "the Class C statement"},
                        },
                    )
                }
            )
        )

        class_b = select(snapshot, "B").rule(RULE)
        class_c = select(snapshot, "C").rule(RULE)

        # Class B names one context, so it has one target per rating: nothing is merged in
        # from the rule's matrix for the contexts it left out.
        self.assertEqual(len(class_b.pain_timeframes), len(PainRating))
        self.assertEqual(
            {target.context for target in class_b.pain_timeframes},
            {ResponseContext.INTERNET_REACHABLE_LIKELY_EXPLOITABLE},
        )
        self.assertEqual(
            {target.timeframe.amount for target in class_b.pain_timeframes}, {Decimal(5)}
        )
        # Class C has an entry that carries no matrix, so it inherits the rule's whole.
        self.assertEqual(class_c.statement, "the Class C statement")
        self.assertEqual(len(class_c.pain_timeframes), len(PainRating) * len(ResponseContext))
        self.assertEqual(
            {target.timeframe.amount for target in class_c.pain_timeframes}, {Decimal(30)}
        )

    def test_a_class_entry_overrides_content_and_nothing_else(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"name": "A Class B Name", "force": "MAY"}},
                    )
                }
            )
        )

        class_b = select(snapshot, "B").rule(RULE)

        self.assertEqual(class_b.name, "Synthetic Rule")
        self.assertEqual(class_b.force, RuleForce.MAY)

    def test_a_range_with_no_unit_and_no_number_is_refused(self) -> None:
        # Read as "no timeframe", this would leave a rule with no clock where the dataset wrote
        # part of one. A bound of zero is still a bound.
        for field, bound in (
            ("timeframe_num_min", 3),
            ("timeframe_num_max", 10),
            ("timeframe_num_min", 0),
            ("timeframe_num_max", 0),
        ):
            for where in ("rule", "entry"):
                with self.subTest(carried_by=where, field=field, bound=bound):
                    fields: dict[str, Any] = {"force": "MUST", "statement": "the rule's statement"}
                    if where == "rule":
                        fields[field] = bound
                    else:
                        fields["varies_by_class"] = {"b": {field: bound}}

                    with self.assertRaisesRegex(
                        PolicyDataError, rf"^{RULE} must provide timeframe_type with {field}$"
                    ):
                        select(edited(plant({RULE: rule_of(**fields)})), "B")

        # An explicit null unit on the rule is no unit: the range beside it is still refused.
        nulled = rule_of(
            force="MUST",
            statement="the rule's statement",
            timeframe_type=None,
            timeframe_num_min=3,
        )
        with self.assertRaisesRegex(
            PolicyDataError, rf"^{RULE} must provide timeframe_type with timeframe_num_min$"
        ):
            select(edited(plant({RULE: nulled})), "B")

        # With a unit, a range and no number, the missing piece is the number, and the older
        # refusal says so.
        ranged = rule_of(
            force="MUST",
            statement="the rule's statement",
            timeframe_type="days",
            timeframe_num_min=3,
            timeframe_num_max=10,
        )
        with self.assertRaisesRegex(
            PolicyDataError, rf"^{RULE} must provide timeframe_type and timeframe_num together$"
        ):
            select(edited(plant({RULE: ranged})), "B")

        # A rule that gives no timeframe field at all still has none, and a null bound on the
        # rule itself is read as absent, as a null number is.
        for fields in ({}, {"timeframe_num_min": None, "timeframe_num_max": None}):
            with self.subTest(no_timeframe=fields):
                rule = rule_of(force="MUST", statement="the rule's statement", **fields)

                self.assertIsNone(select(edited(plant({RULE: rule})), "B").rule(RULE).timeframe)

    def test_a_timeframe_given_as_a_number_and_as_a_range_is_refused(self) -> None:
        # The selector reads the single number only. Inheritance makes the mix reachable: an
        # entry that swaps the rule's number for a range would otherwise keep the number.
        ranged = {"timeframe_num_min": 3, "timeframe_num_max": 10}
        # A bound of zero is still a range field beside the number, not an absent one.
        for field, bound in (*ranged.items(), ("timeframe_num_min", 0), ("timeframe_num_max", 0)):
            with self.subTest(entry_carries=field, bound=bound):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                timeframe_type="days",
                                timeframe_num=7,
                                varies_by_class={"b": {field: bound}},
                            )
                        }
                    )
                )

                with self.assertRaisesRegex(
                    PolicyDataError,
                    rf"{RULE} must not give a timeframe both as timeframe_num and as {field}",
                ):
                    select(snapshot, "B")
                inherited = select(snapshot, "C").rule(RULE).timeframe
                assert inherited is not None
                self.assertEqual(inherited.amount, Decimal(7))

        own = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        timeframe_type="days",
                        timeframe_num=7,
                        **ranged,
                    )
                }
            )
        )
        with self.assertRaisesRegex(PolicyDataError, rf"{RULE} must not give a timeframe both"):
            select(own, "C")

    def test_a_class_without_an_entry_inherits_the_rule(self) -> None:
        for entries in ({"c": {"force": "MAY"}}, {"a": {"statement": "another class"}}, {}):
            with self.subTest(entries=entries):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="SHOULD",
                                statement="the rule's statement",
                                timeframe_type="weeks",
                                timeframe_num=2,
                                varies_by_class=entries,
                            )
                        }
                    )
                )

                inherited = select(snapshot, "B").rule(RULE)

                self.assertEqual(inherited.force, RuleForce.SHOULD)
                self.assertEqual(inherited.statement, "the rule's statement")
                assert inherited.timeframe is not None
                self.assertEqual(inherited.timeframe.unit, TimeframeUnit.WEEKS)

    def test_inheriting_from_a_rule_without_a_force_or_statement_is_refused(self) -> None:
        for missing in ("force", "statement"):
            with self.subTest(missing=missing):
                fields = {"force": "MUST", "statement": "the rule's statement"}
                supplied = fields.pop(missing)
                snapshot = edited(
                    plant({RULE: rule_of(**fields, varies_by_class={"c": {missing: supplied}})})
                )

                self.assertEqual(select(snapshot, "C").rule(RULE).rule_id, RULE)
                with self.assertRaisesRegex(PolicyDataError, rf"{RULE}\.{missing} must be"):
                    select(snapshot, "B")

    def test_half_a_timeframe_after_the_merge_is_refused(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        timeframe_type="days",
                        varies_by_class={"c": {"timeframe_num": 3}},
                    )
                }
            )
        )

        timeframe = select(snapshot, "C").rule(RULE).timeframe
        assert timeframe is not None
        self.assertEqual(timeframe.amount, Decimal(3))
        with self.assertRaisesRegex(
            PolicyDataError, f"{RULE} must provide timeframe_type and timeframe_num together"
        ):
            select(snapshot, "B")

    def test_a_class_entry_must_be_an_object(self) -> None:
        for entry in (None, [], "MUST", 0):
            with self.subTest(entry=entry):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                varies_by_class={"b": entry},
                            )
                        }
                    )
                )

                with self.assertRaisesRegex(
                    PolicyDataError, rf"{RULE}\.varies_by_class\.b must be an object"
                ):
                    select(snapshot, "B")
                self.assertEqual(select(snapshot, "C").rule(RULE).force, RuleForce.MUST)

    def test_the_class_entries_must_be_an_object(self) -> None:
        snapshot = edited(
            plant({RULE: rule_of(force="MUST", statement="a statement", varies_by_class=[])})
        )

        for class_name in ("B", "C"):
            with self.subTest(certification_class=class_name):
                with self.assertRaisesRegex(
                    PolicyDataError, rf"{RULE}\.varies_by_class must be an object"
                ):
                    select(snapshot, class_name)

    def test_a_class_key_the_dataset_schema_does_not_define_is_refused(self) -> None:
        # The upstream schema allows the keys a, b, c and d and nothing else. A key in another
        # spelling would otherwise read as "no entry" and quietly undo what the entry says.
        for key in ("B", "C", " b", "b ", "class_b", "e", ""):
            with self.subTest(key=key):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                varies_by_class={key: {"applicable": False}},
                            )
                        }
                    )
                )

                for class_name in ("B", "C"):
                    with self.assertRaisesRegex(
                        PolicyDataError,
                        rf"{RULE}\.varies_by_class has an unsupported class key {key!r}",
                    ):
                        select(snapshot, class_name)

    def test_an_unsupported_class_key_is_refused_beside_a_supported_one(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={
                            "b": {"statement": "for Class B"},
                            "c": {"statement": "for Class C"},
                            "B": {"applicable": False},
                        },
                    )
                }
            )
        )

        for class_name in ("B", "C"):
            with self.assertRaisesRegex(
                PolicyDataError, rf"{RULE}\.varies_by_class has an unsupported class key 'B'"
            ):
                select(snapshot, class_name)

    def test_every_class_key_the_dataset_schema_defines_is_read(self) -> None:
        entries = {key: {"statement": f"for class {key}"} for key in ("a", "b", "c", "d")}
        snapshot = edited(
            plant({RULE: rule_of(force="MUST", statement="shared", varies_by_class=entries)})
        )

        self.assertEqual(select(snapshot, "B").rule(RULE).statement, "for class b")
        self.assertEqual(select(snapshot, "C").rule(RULE).statement, "for class c")

    def test_a_null_in_place_of_the_class_entries_is_refused(self) -> None:
        snapshot = edited(
            plant({RULE: rule_of(force="MUST", statement="a statement", varies_by_class=None)})
        )

        with self.assertRaisesRegex(PolicyDataError, rf"{RULE}\.varies_by_class must be an object"):
            select(snapshot, "B")

    def test_a_class_entry_cannot_null_out_a_field_it_inherits(self) -> None:
        every_context = tuple(context.value for context in ResponseContext)
        for field in CONTENT_FIELDS:
            with self.subTest(field=field):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                timeframe_type="days",
                                timeframe_num=7,
                                pain_timeframes=matrix(30, every_context),
                                varies_by_class={"c": {field: None}},
                            )
                        }
                    )
                )

                inherited = select(snapshot, "B").rule(RULE)
                self.assertIsNotNone(inherited.timeframe)
                self.assertEqual(
                    len(inherited.pain_timeframes), len(PainRating) * len(ResponseContext)
                )
                with self.assertRaisesRegex(
                    PolicyDataError, rf"{RULE}\.varies_by_class\.c\.{field} must not be null"
                ):
                    select(snapshot, "C")

    def test_a_class_entry_cannot_carry_a_null_range_endpoint(self) -> None:
        for field in ("timeframe_num_min", "timeframe_num_max"):
            with self.subTest(field=field):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                timeframe_type="days",
                                timeframe_num=7,
                                varies_by_class={"b": {field: None}},
                            )
                        }
                    )
                )

                with self.assertRaisesRegex(
                    PolicyDataError, rf"{RULE}\.varies_by_class\.b\.{field} must not be null"
                ):
                    select(snapshot, "B")
                inherited = select(snapshot, "C").rule(RULE).timeframe
                assert inherited is not None
                self.assertEqual(inherited.amount, Decimal(7))

    def test_a_class_entry_cannot_null_out_both_halves_of_a_timeframe(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        timeframe_type="days",
                        timeframe_num=7,
                        varies_by_class={"b": {"timeframe_type": None, "timeframe_num": None}},
                    )
                }
            )
        )

        with self.assertRaisesRegex(
            PolicyDataError, rf"{RULE}\.varies_by_class\.b\.timeframe_type must not be null"
        ):
            select(snapshot, "B")

    def test_scope_specific_subset_definitions_are_refused(self) -> None:
        # The shared definition omits Class B and the 20x one adds it: the case where reading
        # the shared list alone would drop a rule. Refused whether a 20x rule uses it or not.
        shared = {**PROVIDER_REACH, "classes": ["C"]}
        scoped = {"applicability": {**PROVIDER_REACH, "classes": ["B", "C"]}}
        for document in ("VDR", "VER"):
            for used in (True, False):
                with self.subTest(document=document, used=used):

                    def declare(
                        data: dict[str, Any], document: str = document, used: bool = used
                    ) -> None:
                        family = data["FRR"][document]
                        family["info"]["subsets"][SUBSET] = {"applicability": shared}
                        family["info"]["20x"] = {"subsets": {SUBSET: scoped}}
                        if used:
                            rule = rule_of(force="MUST", statement="the rule's statement")
                            family["data"].setdefault("20x", {})[SUBSET] = {RULE: rule}

                    with self.assertRaisesRegex(
                        PolicyDataError, rf"{document}\.info\.20x\.subsets is not supported"
                    ):
                        select(edited(declare), "B")

    def test_only_the_profile_type_is_checked_for_subsets_of_its_own(self) -> None:
        bundled = load_bundled_policy(CertificationProfile(CertificationClass.B))
        reach = {"applicability": {**PROVIDER_REACH, "classes": ["B", "C"]}}
        for scope, value in (
            ("20x", {"subsets": {}}),
            ("20x", {}),
            ("rev5", {"subsets": {"TFR": reach}}),
            ("all", {"subsets": {"TFR": reach}}),
        ):
            with self.subTest(scope=scope, value=value):

                def declare(data: dict[str, Any], scope: str = scope, value: Any = value) -> None:
                    data["FRR"]["VDR"]["info"][scope] = value

                self.assertEqual(select(edited(declare), "B").rules, bundled.rules)

        for document in ("VDR", "VER"):
            for value in (None, [], "subsets", 5, False):
                with self.subTest(document=document, malformed_scope=value):

                    def malform(
                        data: dict[str, Any], document: str = document, value: Any = value
                    ) -> None:
                        data["FRR"][document]["info"]["20x"] = value

                    with self.assertRaisesRegex(
                        PolicyDataError, rf"{document}\.info\.20x must be an object"
                    ):
                        select(edited(malform), "B")

        for document in ("VDR", "VER"):
            for value in (None, [], "TFR", 0, False):
                with self.subTest(document=document, malformed_subsets=value):

                    def malform_subsets(
                        data: dict[str, Any], document: str = document, value: Any = value
                    ) -> None:
                        data["FRR"][document]["info"]["20x"] = {"subsets": value}

                    with self.assertRaisesRegex(
                        PolicyDataError, rf"{document}\.info\.20x\.subsets must be an object"
                    ):
                        select(edited(malform_subsets), "B")

    def test_both_shapes_of_the_bundled_dataset_select_the_same_policy(self) -> None:
        full_copies = load_bundled_rule_source_snapshot().data
        as_full_copies(full_copies)
        sparse_overrides = load_bundled_rule_source_snapshot().data
        as_sparse_overrides(sparse_overrides)
        # Whichever shape the bundle is in, the other one is a real rewrite of it.
        self.assertNotEqual(full_copies, sparse_overrides)

        for class_name in CertificationClass:
            bundled = load_bundled_policy(CertificationProfile(class_name))
            for shape, data in (
                ("full copies", full_copies),
                ("sparse overrides", sparse_overrides),
            ):
                with self.subTest(certification_class=class_name.value, shape=shape):
                    policy = select(pinned(data), class_name.value)

                    self.assertEqual(policy.rules, bundled.rules)
                    self.assertEqual(policy.not_applicable, bundled.not_applicable)


class ClassApplicabilityTests(unittest.TestCase):
    """`applicable` overrides a subset's class list for one rule, in either direction."""

    def test_a_rule_marked_not_applicable_is_left_out_and_named(self) -> None:
        for off, on in (("B", "C"), ("C", "B")):
            with self.subTest(not_applicable_to=off):
                snapshot = edited(
                    plant(
                        {
                            RULE: rule_of(
                                force="MUST",
                                statement="the rule's statement",
                                varies_by_class={off.lower(): {"applicable": False}},
                            )
                        }
                    )
                )

                left_out = select(snapshot, off)
                selected = select(snapshot, on)

                self.assertNotIn(RULE, {rule.rule_id for rule in left_out.rules})
                self.assertEqual(left_out.not_applicable, (RULE,))
                with self.assertRaisesRegex(
                    PolicyRuleNotFoundError, f"rule '{RULE}' is not applicable to Class {off}$"
                ):
                    left_out.rule(RULE)
                with self.assertRaisesRegex(
                    PolicyRuleNotFoundError, f"rule '{OTHER}' is not selected for Class {off}$"
                ):
                    left_out.rule(OTHER)
                self.assertEqual(selected.rule(RULE).force, RuleForce.MUST)
                self.assertEqual(selected.not_applicable, ())

    def test_a_policy_built_without_the_list_marks_nothing_not_applicable(self) -> None:
        bundled = load_bundled_policy(CertificationProfile(CertificationClass.B))

        policy = SelectedPolicy(
            profile=bundled.profile, provenance=bundled.provenance, rules=bundled.rules
        )

        self.assertEqual(policy.not_applicable, ())
        self.assertEqual(policy, bundled)

    def test_not_applicable_rules_are_named_in_rule_id_order(self) -> None:
        off = rule_of(
            force="MUST", statement="a statement", varies_by_class={"c": {"applicable": False}}
        )
        ids = [f"VDR-TFR-ZZ{digit}" for digit in (7, 2, 9, 1, 5, 3)]
        snapshot = edited(plant({rule_id: off for rule_id in ids}))

        self.assertEqual(select(snapshot, "C").not_applicable, tuple(sorted(ids)))
        self.assertNotEqual(ids, sorted(ids))
        self.assertEqual(select(snapshot, "B").not_applicable, ())

    def test_a_not_applicable_entry_is_a_selector_and_its_rule_is_not_read(self) -> None:
        snapshot = edited(
            plant({RULE: {"varies_by_class": {"b": {"applicable": False, "force": "NEVER"}}}})
        )

        self.assertEqual(select(snapshot, "B").not_applicable, (RULE,))
        with self.assertRaisesRegex(PolicyDataError, rf"{RULE}\.name must be"):
            select(snapshot, "C")

    def test_applicable_true_selects_a_rule_its_subset_does_not_list(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"applicable": True, "force": "MAY"}},
                    ),
                    OTHER: rule_of(force="MUST", statement="another statement"),
                },
                subset=SUBSET,
                applicability={**PROVIDER_REACH, "classes": ["C"]},
            )
        )

        class_b = select(snapshot, "B")
        class_c = select(snapshot, "C")

        self.assertEqual(class_b.rule(RULE).force, RuleForce.MAY)
        self.assertEqual(class_b.rule(RULE).subset_id, SUBSET)
        with self.assertRaisesRegex(PolicyRuleNotFoundError, "is not selected for Class B"):
            class_b.rule(OTHER)
        self.assertEqual(class_b.not_applicable, ())
        self.assertEqual(class_c.rule(RULE).force, RuleForce.MUST)
        self.assertEqual(class_c.rule(OTHER).force, RuleForce.MUST)

    def test_applicable_true_changes_nothing_in_a_subset_that_lists_the_class(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"applicable": True}},
                    )
                }
            )
        )

        class_b = select(snapshot, "B")

        self.assertEqual(class_b.rule(RULE).force, RuleForce.MUST)
        self.assertEqual(class_b.not_applicable, ())

    def test_applicable_never_crosses_type_path_or_affected_party(self) -> None:
        for dimension, value in (
            ("types", ["Rev5"]),
            ("paths", ["Agency"]),
            ("affects", ["Agencies"]),
        ):
            for classes in (["C"], ["B", "C"]):
                for mark in (True, False):
                    with self.subTest(dimension=dimension, classes=classes, applicable=mark):
                        snapshot = edited(
                            plant(
                                {
                                    RULE: rule_of(
                                        force="MUST",
                                        statement="the rule's statement",
                                        varies_by_class={"b": {"applicable": mark}},
                                    )
                                },
                                subset=SUBSET,
                                applicability={
                                    **PROVIDER_REACH,
                                    "classes": classes,
                                    dimension: value,
                                },
                            )
                        )

                        class_b = select(snapshot, "B")

                        self.assertNotIn(RULE, {rule.rule_id for rule in class_b.rules})
                        self.assertEqual(class_b.not_applicable, ())

    def test_applicable_is_read_in_every_document_and_scope(self) -> None:
        for document in ("VDR", "VER"):
            for scope in ("all", "20x"):
                with self.subTest(document=document, scope=scope):
                    snapshot = edited(
                        plant(
                            {
                                RULE: rule_of(
                                    force="MUST",
                                    statement="the rule's statement",
                                    varies_by_class={"b": {"applicable": True}},
                                ),
                                OTHER: rule_of(
                                    force="MUST",
                                    statement="another statement",
                                    varies_by_class={"b": {"applicable": False}},
                                ),
                            },
                            document=document,
                            scope=scope,
                            subset=SUBSET,
                            applicability={**PROVIDER_REACH, "classes": ["C"]},
                        )
                    )

                    class_b = select(snapshot, "B")

                    self.assertEqual(class_b.rule(RULE).document_id, document)
                    self.assertEqual(class_b.rule(RULE).source_scope, scope)
                    self.assertEqual(class_b.not_applicable, (OTHER,))

    def test_a_subset_that_omits_the_class_is_still_read_for_shape(self) -> None:
        reach = {**PROVIDER_REACH, "classes": ["C"]}
        for label, rule, message in (
            ("rule", 5, rf"{RULE} must be an object"),
            (
                "entries",
                {"name": "Synthetic Rule", "varies_by_class": []},
                rf"{RULE}\.varies_by_class must be an object",
            ),
            ("rules", None, rf"VDR\.data\.all\.{SUBSET} must be an object"),
            (
                "class key",
                {"name": "Synthetic Rule", "varies_by_class": {"B": {"force": "MAY"}}},
                rf"{RULE}\.varies_by_class has an unsupported class key 'B'",
            ),
            (
                "class entry",
                {"name": "Synthetic Rule", "varies_by_class": {"b": 5}},
                rf"{RULE}\.varies_by_class\.b must be an object",
            ),
        ):
            with self.subTest(malformed=label):

                def edit(data: dict[str, Any], label: str = label, rule: Any = rule) -> None:
                    family = data["FRR"]["VDR"]
                    family["info"]["subsets"][SUBSET] = {"applicability": reach}
                    family["data"]["all"][SUBSET] = 5 if label == "rules" else {RULE: rule}

                with self.assertRaisesRegex(PolicyDataError, message):
                    select(edited(edit), "B")

        # Content is read only for a rule that is selected: a bad force here is Class C's.
        unread = edited(
            plant(
                {RULE: rule_of(force="NEVER", statement="the rule's statement")},
                subset=SUBSET,
                applicability=reach,
            )
        )
        self.assertNotIn(RULE, {rule.rule_id for rule in select(unread, "B").rules})
        with self.assertRaisesRegex(PolicyDataError, rf"{RULE}\.force has unsupported value"):
            select(unread, "C")

    def test_a_not_applicable_mark_is_named_even_where_the_subset_omits_the_class(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"applicable": False}},
                    )
                },
                subset=SUBSET,
                applicability={**PROVIDER_REACH, "classes": ["C"]},
            )
        )

        self.assertEqual(select(snapshot, "B").not_applicable, (RULE,))

    def test_applicable_must_be_a_boolean(self) -> None:
        for bad, good in (("B", "C"), ("C", "B")):
            for classes in (["B", "C"], [good]):
                for value in ("false", "true", 0, 1, None, []):
                    with self.subTest(certification_class=bad, classes=classes, value=value):
                        snapshot = edited(
                            plant(
                                {
                                    RULE: rule_of(
                                        force="MUST",
                                        statement="the rule's statement",
                                        varies_by_class={bad.lower(): {"applicable": value}},
                                    )
                                },
                                subset=SUBSET,
                                applicability={**PROVIDER_REACH, "classes": classes},
                            )
                        )

                        with self.assertRaisesRegex(
                            PolicyDataError,
                            rf"{RULE}\.varies_by_class\.{bad.lower()}\.applicable "
                            "must be a boolean",
                        ):
                            select(snapshot, bad)
                        self.assertEqual(select(snapshot, good).rule(RULE).force, RuleForce.MUST)

    def test_a_subset_out_of_reach_is_not_read_for_class_entries(self) -> None:
        for dimension, value in (
            ("types", ["Rev5"]),
            ("paths", ["Agency"]),
            ("affects", ["Agencies"]),
        ):
            with self.subTest(dimension=dimension):
                snapshot = edited(
                    plant(
                        {RULE: {"varies_by_class": {"B": {"applicable": "yes"}, "b": None}}},
                        subset=SUBSET,
                        applicability={**PROVIDER_REACH, "classes": ["B", "C"], dimension: value},
                    )
                )

                class_b = select(snapshot, "B")

                self.assertNotIn(RULE, {rule.rule_id for rule in class_b.rules})
                self.assertEqual(class_b.not_applicable, ())

    def test_content_alone_does_not_select_a_rule_its_subset_does_not_list(self) -> None:
        snapshot = edited(
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"force": "SHOULD", "statement": "for Class B"}},
                    )
                },
                subset=SUBSET,
                applicability={**PROVIDER_REACH, "classes": ["C"]},
            )
        )

        class_b = select(snapshot, "B")

        self.assertNotIn(RULE, {rule.rule_id for rule in class_b.rules})
        self.assertEqual(class_b.not_applicable, ())
        self.assertEqual(select(snapshot, "C").rule(RULE).force, RuleForce.MUST)

    def test_a_rule_read_twice_is_a_duplicate_whether_selected_or_not_applicable(self) -> None:
        on = rule_of(force="MUST", statement="the rule's statement")
        off = rule_of(
            force="MUST",
            statement="the rule's statement",
            varies_by_class={"b": {"applicable": False}},
        )
        for first, second in ((on, on), (on, off), (off, on), (off, off)):
            with self.subTest(first=first, second=second):

                def edit(
                    data: dict[str, Any],
                    first: dict[str, Any] = first,
                    second: dict[str, Any] = second,
                ) -> None:
                    plant({RULE: first}, scope="all")(data)
                    plant({RULE: second}, scope="20x")(data)

                with self.assertRaisesRegex(
                    PolicyDataError, f"duplicate selected rule identifier: {RULE}"
                ):
                    select(edited(edit), "B")

    def test_a_copy_in_a_subset_that_omits_the_class_is_not_a_second_reading(self) -> None:
        def edit(data: dict[str, Any]) -> None:
            plant({RULE: rule_of(force="MUST", statement="the rule's statement")})(data)
            plant(
                {RULE: rule_of(force="MAY", statement="a Class C copy")},
                scope="20x",
                subset=SUBSET,
                applicability={**PROVIDER_REACH, "classes": ["C"]},
            )(data)

        snapshot = edited(edit)

        self.assertEqual(select(snapshot, "B").rule(RULE).force, RuleForce.MUST)
        with self.assertRaisesRegex(PolicyDataError, f"duplicate selected rule identifier: {RULE}"):
            select(snapshot, "C")

    def test_a_rule_that_switches_itself_on_twice_is_a_duplicate(self) -> None:
        switched_on = rule_of(
            force="MUST",
            statement="the rule's statement",
            varies_by_class={"b": {"applicable": True}},
        )

        def edit(data: dict[str, Any]) -> None:
            for scope in ("all", "20x"):
                plant(
                    {RULE: switched_on},
                    scope=scope,
                    subset=SUBSET,
                    applicability={**PROVIDER_REACH, "classes": ["C"]},
                )(data)

        with self.assertRaisesRegex(PolicyDataError, f"duplicate selected rule identifier: {RULE}"):
            select(edited(edit), "B")

    def test_required_rules_marked_not_applicable_are_named_in_rule_id_order(self) -> None:
        def edit(data: dict[str, Any]) -> None:
            for rule_id in ("VER-TFR-MAV", "VER-TFR-EVU", "VDR-TFR-PVR"):
                rule = real_rule(data, rule_id)
                rule["varies_by_class"] = {
                    **rule.get("varies_by_class", {}),
                    "b": {"applicable": False},
                }

        with self.assertRaisesRegex(
            PolicyDataError,
            "missing required operational rules: VDR-TFR-PVR, VER-TFR-EVU, VER-TFR-MAV; "
            "not applicable to Class B: VDR-TFR-PVR, VER-TFR-EVU, VER-TFR-MAV$",
        ):
            select(edited(edit), "B")

    def test_a_required_rule_marked_not_applicable_refuses_the_policy_and_says_why(self) -> None:
        for off, on in (("B", "C"), ("C", "B")):
            with self.subTest(not_applicable_to=off):

                def edit(data: dict[str, Any], off: str = off) -> None:
                    rule = data["FRR"]["VER"]["data"]["all"]["TFR"]["VER-TFR-EVU"]
                    rule["varies_by_class"] = {
                        **rule.get("varies_by_class", {}),
                        off.lower(): {"applicable": False},
                    }

                snapshot = edited(edit)

                with self.assertRaisesRegex(
                    PolicyDataError,
                    "missing required operational rules: VER-TFR-EVU; "
                    f"not applicable to Class {off}: VER-TFR-EVU$",
                ):
                    select(snapshot, off)
                self.assertEqual(select(snapshot, on).not_applicable, ())

    def test_a_missing_required_rule_is_not_called_not_applicable(self) -> None:
        def edit(data: dict[str, Any]) -> None:
            del data["FRR"]["VER"]["data"]["all"]["TFR"]["VER-TFR-EVU"]
            # A rule that really is not applicable must not be offered as the reason.
            plant(
                {
                    RULE: rule_of(
                        force="MUST",
                        statement="the rule's statement",
                        varies_by_class={"b": {"applicable": False}},
                    )
                }
            )(data)

        with self.assertRaisesRegex(
            PolicyDataError, "missing required operational rules: VER-TFR-EVU$"
        ):
            select(edited(edit), "B")

    def test_the_bundled_dataset_marks_nothing_not_applicable(self) -> None:
        # A tripwire. What a coverage, change or reporting clock does when its rule is not
        # applicable to the class is not built (ADR 0005 amendment 2026-12-06), because no
        # supported class meets it. The day a pin does, this fails and that work is due.
        for class_name in CertificationClass:
            with self.subTest(certification_class=class_name.value):
                policy = load_bundled_policy(CertificationProfile(class_name))

                self.assertEqual(policy.not_applicable, ())

        data = load_bundled_rule_source_snapshot().data
        supported = {class_name.value.lower() for class_name in CertificationClass}
        marked = sorted(
            f"{rule_id}.{class_key}"
            for document in ("VDR", "VER")
            for scope in data["FRR"][document]["data"].values()
            for subset in scope.values()
            for rule_id, rule in subset.items()
            for class_key, entry in rule.get("varies_by_class", {}).items()
            if class_key in supported and "applicable" in entry
        )

        self.assertEqual(marked, [], "a supported class now carries an applicable marker")


if __name__ == "__main__":
    unittest.main()
