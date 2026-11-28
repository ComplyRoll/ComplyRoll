# ******************************************************************************
# *Title: Reporting Log Reader Tests*
# *Author: Kyle Versluis*
# *Description: Unit tests for the declared reporting log reader.*
# ******************************************************************************
"""Tests for the reporting log reader: loading, bounds, refusals and canonical order."""

# *--- Imports ---*

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from complyroll.policy import REPORTING_RULE_IDS
from complyroll.reports import (
    MAX_REPORTING_BYTES,
    MAX_REPORTING_DELIVERIES,
    Delivery,
    ReportingLog,
    ReportingRule,
    ReportInputError,
    load_reporting_log,
    parse_reporting_log,
)
from complyroll.reports.inventory import MAX_REFERENCE_CHARS
from complyroll.reports.reporting_input import (
    REPORTING_LIMITS,
    REPORTING_SCHEMA,
    REPORTING_SCHEMA_VERSION,
)

# *--- Fixtures ---*

REPO_ROOT = Path(__file__).parent.parent
EXAMPLE = REPO_ROOT / "examples" / "reporting.json"
EXAMPLE_INVENTORY = REPO_ROOT / "examples" / "inventory.json"
LOG_NAME = "reporting.json"
MHR = "VER-TFR-MHR"
MRH = "VER-TFR-MRH"
SINCE = datetime(2026, 7, 1, tzinfo=UTC)
SINCE_TEXT = "2026-07-01T00:00:00Z"
#: Every refusal message stays under this many characters, whatever the input held.
MAX_MESSAGE_CHARS = 400
MISSING = object()
#: Identity text the adapters refuse, so a reference is refused too (ADR 0011 decision 10).
PROHIBITED_TEXT = {
    "escape": "ticket\x1b[31m",
    "newline": "ticket 1\n",
    "tab": "ticket\t1",
    "zero width space": "ticket" + chr(0x200B) + "1",
    "right-to-left override": "ticket" + chr(0x202E) + "1",
}


def example() -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(EXAMPLE.read_bytes())
    return payload


def encoded(payload: object) -> bytes:
    return json.dumps(payload).encode("utf-8")


def changed(target: dict[str, Any], key: str, value: object) -> None:
    """Replace one field in place, or remove it when value is MISSING."""
    if value is MISSING:
        del target[key]
    else:
        target[key] = value


def with_root(key: str, value: object) -> bytes:
    payload = example()
    changed(payload, key, value)
    return encoded(payload)


def with_rule(key: str, value: object, index: int = 0) -> bytes:
    """Return the example with one field of one rule replaced; rule 0 is VER-TFR-MHR."""
    payload = example()
    changed(payload["rules"][index], key, value)
    return encoded(payload)


def with_delivery(key: str, value: object, position: int = 0) -> bytes:
    """Return the example with one field of one VER-TFR-MHR delivery replaced."""
    payload = example()
    changed(payload["rules"][0]["deliveries"][position], key, value)
    return encoded(payload)


def rule(rule_id: str = MHR, since: str = SINCE_TEXT, **fields: object) -> dict[str, Any]:
    entry: dict[str, Any] = {"ruleId": rule_id, "since": since}
    entry.update(fields)
    return entry


def document(rules: list[Any], name: str = "test-reporting-log") -> bytes:
    return encoded(
        {
            "schema": REPORTING_SCHEMA,
            "schemaVersion": REPORTING_SCHEMA_VERSION,
            "name": name,
            "rules": rules,
        }
    )


def deliveries(count: int, start: datetime = SINCE) -> list[dict[str, str]]:
    """Return `count` deliveries one second apart from `start`, with no reference."""
    return [
        {"deliveredAt": (start + timedelta(seconds=n)).isoformat().replace("+00:00", "Z")}
        for n in range(count)
    ]


def nested_lists(depth: int) -> object:
    """Return a JSON list nested `depth` levels deep."""
    value: object = []
    for _ in range(depth - 1):
        value = [value]
    return value


# *--- Loader ---*


class ReportingLogLoaderTests(unittest.TestCase):
    """The example log and every accepted form read back as one validated log."""

    def test_the_example_loads_with_its_identity(self) -> None:
        content = EXAMPLE.read_bytes()
        log = parse_reporting_log(content)

        self.assertEqual(log.name, "example-reporting-log")
        self.assertEqual(log.sha256, hashlib.sha256(content).hexdigest())
        self.assertEqual(log.size_bytes, len(content))
        self.assertEqual([item.rule_id for item in log.rules], [MHR, MRH])
        self.assertEqual(load_reporting_log(EXAMPLE), log)

    def test_the_example_carries_every_declared_delivery_in_utc(self) -> None:
        log = parse_reporting_log(EXAMPLE.read_bytes())
        monthly = log.rule_for(MHR)
        historical = log.rule_for(MRH)
        assert monthly is not None and historical is not None

        self.assertEqual(monthly.since, datetime(2026, 5, 1, tzinfo=UTC))
        self.assertEqual(
            [item.delivered_at for item in monthly.deliveries],
            [
                datetime(2026, 5, 28, 15, tzinfo=UTC),
                datetime(2026, 7, 6, 15, tzinfo=UTC),
                datetime(2026, 8, 4, 15, tzinfo=UTC),
                datetime(2026, 9, 2, 15, tzinfo=UTC),
            ],
        )
        self.assertEqual(monthly.deliveries[0].reference, "monthly report ticket RPT-0528")
        self.assertEqual(historical.since, SINCE)
        self.assertEqual(len(historical.deliveries), 3)
        for item in (*monthly.deliveries, historical.since):
            instant = item.delivered_at if isinstance(item, Delivery) else item
            self.assertIs(instant.tzinfo, UTC)

    def test_the_example_round_trips_through_its_canonical_document(self) -> None:
        log = parse_reporting_log(EXAMPLE.read_bytes())
        again = parse_reporting_log(encoded(log.to_document()))

        self.assertEqual(again.rules, log.rules)
        self.assertEqual(again.name, log.name)
        self.assertEqual(log.to_document(), example())

    def test_rules_and_deliveries_take_one_order_whatever_the_file_order(self) -> None:
        payload = example()
        payload["rules"].reverse()
        for item in payload["rules"]:
            item["deliveries"].reverse()
        reordered = parse_reporting_log(encoded(payload))
        original = parse_reporting_log(EXAMPLE.read_bytes())

        self.assertEqual(reordered.rules, original.rules)
        self.assertNotEqual(reordered.sha256, original.sha256)

    def test_deliveries_read_absent_null_and_empty_alike(self) -> None:
        for label, fields in (
            ("absent", {}),
            ("null", {"deliveries": None}),
            ("empty", {"deliveries": []}),
        ):
            with self.subTest(case=label):
                (item,) = parse_reporting_log(document([rule(**fields)])).rules
                self.assertEqual(item.deliveries, ())

    def test_a_reference_reads_absent_and_null_alike(self) -> None:
        for label, value in (("absent", MISSING), ("null", None)):
            with self.subTest(case=label):
                log = parse_reporting_log(with_delivery("reference", value))
                monthly = log.rule_for(MHR)
                assert monthly is not None
                self.assertIsNone(monthly.deliveries[0].reference)
                self.assertNotIn("reference", monthly.deliveries[0].to_dict())

    def test_a_reference_at_its_512_character_bound_is_accepted(self) -> None:
        text = "r" * MAX_REFERENCE_CHARS
        log = parse_reporting_log(with_delivery("reference", text))
        monthly = log.rule_for(MHR)
        assert monthly is not None
        self.assertEqual(monthly.deliveries[0].reference, text)

    def test_printable_unicode_and_inner_spaces_are_accepted_in_a_reference(self) -> None:
        accented = chr(0xE9)
        text = f"rapport mensuel {accented}t{accented} 2026"
        log = parse_reporting_log(with_delivery("reference", text))
        monthly = log.rule_for(MHR)
        assert monthly is not None
        self.assertEqual(monthly.deliveries[0].reference, text)

    def test_an_offset_instant_is_normalized_to_utc(self) -> None:
        content = document(
            [
                rule(
                    since="2026-06-30T20:00:00-04:00",
                    deliveries=[{"deliveredAt": "2026-07-02T05:30:00+05:30"}],
                )
            ]
        )
        (item,) = parse_reporting_log(content).rules

        self.assertEqual(item.since, SINCE)
        self.assertEqual(item.deliveries[0].delivered_at, datetime(2026, 7, 2, tzinfo=UTC))
        self.assertIs(item.since.tzinfo, UTC)

    def test_a_fraction_past_six_digits_is_read_at_the_microsecond(self) -> None:
        # A limit inherited from the inventory's instant reader (ADR 0020, Limits): it takes up
        # to nine fractional digits, keeps six and drops the rest, so instants that truncate to
        # one microsecond are one instant; two less than a microsecond apart need not be.
        (item,) = parse_reporting_log(
            document([rule(deliveries=[{"deliveredAt": "2026-07-02T00:00:00.123456789Z"}])])
        ).rules
        self.assertEqual(
            item.deliveries[0].delivered_at, datetime(2026, 7, 2, 0, 0, 0, 123456, tzinfo=UTC)
        )
        near = [
            {"deliveredAt": "2026-07-02T00:00:00.1234561Z"},
            {"deliveredAt": "2026-07-02T00:00:00.1234569Z"},
        ]
        with self.assertRaises(ReportInputError) as caught:
            parse_reporting_log(document([rule(deliveries=near)]))
        self.assertEqual(
            str(caught.exception),
            "reporting log rules[0].deliveries[1]: deliveredAt is the same instant as "
            "rules[0].deliveries[0]",
        )
        # 0.2 microsecond apart, across a microsecond boundary: two instants.
        apart = [
            {"deliveredAt": "2026-07-02T00:00:00.0000009Z"},
            {"deliveredAt": "2026-07-02T00:00:00.0000011Z"},
        ]
        (item,) = parse_reporting_log(document([rule(deliveries=apart)])).rules
        self.assertEqual([value.delivered_at.microsecond for value in item.deliveries], [0, 1])
        # Ten fractional digits are refused, not truncated.
        ten = [{"deliveredAt": "2026-07-02T00:00:00.1234567890Z"}]
        with self.assertRaises(ReportInputError) as caught:
            parse_reporting_log(document([rule(deliveries=ten)]))
        self.assertIn("deliveredAt must be an RFC 3339 timestamp", str(caught.exception))

    def test_a_delivery_exactly_at_since_is_accepted(self) -> None:
        (item,) = parse_reporting_log(
            document([rule(deliveries=[{"deliveredAt": SINCE_TEXT}])])
        ).rules
        self.assertEqual(item.deliveries[0].delivered_at, item.since)

    def test_a_log_that_lists_no_rule_is_accepted(self) -> None:
        log = parse_reporting_log(document([]))
        self.assertEqual(log.rules, ())
        for rule_id in REPORTING_RULE_IDS:
            self.assertIsNone(log.rule_for(rule_id))

    def test_each_rule_reads_alone(self) -> None:
        for rule_id in REPORTING_RULE_IDS:
            with self.subTest(rule=rule_id):
                log = parse_reporting_log(document([rule(rule_id)]))
                self.assertEqual([item.rule_id for item in log.rules], [rule_id])

    def test_the_published_bounds(self) -> None:
        self.assertEqual(MAX_REPORTING_BYTES, 1024 * 1024)
        self.assertEqual(MAX_REPORTING_DELIVERIES, 10_000)
        self.assertEqual(REPORTING_LIMITS.max_artifact_bytes, MAX_REPORTING_BYTES)
        self.assertEqual(REPORTING_LIMITS.max_json_depth, 16)
        self.assertEqual(REPORTING_SCHEMA, "complyroll.reporting")
        self.assertEqual(REPORTING_SCHEMA_VERSION, 1)
        self.assertEqual(REPORTING_RULE_IDS, (MHR, MRH))

    def test_the_delivery_bound_is_inclusive_and_per_rule(self) -> None:
        content = document(
            [
                rule(MHR, deliveries=deliveries(MAX_REPORTING_DELIVERIES)),
                rule(MRH, deliveries=deliveries(MAX_REPORTING_DELIVERIES)),
            ]
        )
        self.assertLessEqual(len(content), MAX_REPORTING_BYTES)
        log = parse_reporting_log(content)
        self.assertEqual([len(item.deliveries) for item in log.rules], [10_000, 10_000])

    def test_a_file_at_the_byte_bound_loads(self) -> None:
        content = EXAMPLE.read_bytes()
        padded = content + b" " * (MAX_REPORTING_BYTES - len(content))
        self.assertEqual(len(padded), MAX_REPORTING_BYTES)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / LOG_NAME
            path.write_bytes(padded)
            self.assertEqual(load_reporting_log(path).size_bytes, MAX_REPORTING_BYTES)

    def test_nesting_at_the_depth_bound_reaches_the_field_rules(self) -> None:
        # Fifteen levels under the root object reach the bound, and the name rule refuses it.
        with self.assertRaises(ReportInputError) as caught:
            parse_reporting_log(with_root("name", nested_lists(15)))
        self.assertIn("name must be a JSON string", str(caught.exception))

    def test_a_bom_is_tolerated_and_the_digest_covers_it(self) -> None:
        content = b"\xef\xbb\xbf" + EXAMPLE.read_bytes()
        log = parse_reporting_log(content)
        self.assertEqual(log.sha256, hashlib.sha256(content).hexdigest())
        self.assertEqual(log.rules, parse_reporting_log(EXAMPLE.read_bytes()).rules)

    def test_two_loads_are_equal_and_hash_equal(self) -> None:
        first = load_reporting_log(EXAMPLE)
        second = load_reporting_log(EXAMPLE)
        self.assertEqual(first, second)
        self.assertEqual(hash(first), hash(second))

    def test_parse_reporting_log_takes_bytes_only(self) -> None:
        with self.assertRaisesRegex(TypeError, "content must be bytes"):
            parse_reporting_log(EXAMPLE.read_text(encoding="utf-8"))  # type: ignore[arg-type]


class ReportingLogInvariantTests(unittest.TestCase):
    """A log built directly holds the rules the reader holds a file to."""

    def test_a_directly_built_log_refuses_unsorted_or_repeated_rules(self) -> None:
        monthly = ReportingRule(MHR, SINCE)
        historical = ReportingRule(MRH, SINCE)
        for rules in ((historical, monthly), (monthly, monthly)):
            with self.subTest(rules=[item.rule_id for item in rules]):
                with self.assertRaisesRegex(ValueError, "sorted by rule id"):
                    ReportingLog(name="n", sha256="0" * 64, size_bytes=1, rules=rules)

    def test_a_directly_built_rule_holds_the_field_rules(self) -> None:
        early = Delivery(SINCE - timedelta(seconds=1))
        first = Delivery(SINCE)
        second = Delivery(SINCE + timedelta(days=1))
        with self.assertRaisesRegex(ValueError, "not a reporting rule"):
            ReportingRule("VDR-TFR-MVX", SINCE)
        with self.assertRaisesRegex(ValueError, "time order"):
            ReportingRule(MHR, SINCE, (second, first))
        with self.assertRaisesRegex(ValueError, "time order"):
            ReportingRule(MHR, SINCE, (first, first))
        with self.assertRaisesRegex(ValueError, "precede since"):
            ReportingRule(MHR, SINCE, (early,))
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            ReportingRule(MHR, SINCE.replace(tzinfo=None))

    def test_a_directly_built_rule_compares_both_occurrences_of_a_repeated_hour_as_instants(
        self,
    ) -> None:
        # New York repeats 01:00 to 02:00 on 1 November 2026: fold 0 is EDT (-04:00), fold 1
        # is EST (-05:00). Same-zone datetimes compare by wall time, so each is read in UTC.
        zone = ZoneInfo("America/New_York")
        second_130 = datetime(2026, 11, 1, 1, 30, fold=1, tzinfo=zone)
        first_145 = datetime(2026, 11, 1, 1, 45, fold=0, tzinfo=zone)
        second_145 = datetime(2026, 11, 1, 1, 45, fold=1, tzinfo=zone)
        first_130 = datetime(2026, 11, 1, 1, 30, fold=0, tzinfo=zone)

        # 01:45 EDT is 05:45Z, before a since of 01:30 EST, 06:30Z.
        with self.assertRaisesRegex(ValueError, "precede since"):
            ReportingRule(MHR, second_130, (Delivery(first_145),))
        accepted = ReportingRule(MHR, second_130, (Delivery(second_145),))
        self.assertEqual(accepted.since, datetime(2026, 11, 1, 6, 30, tzinfo=UTC))
        self.assertEqual(
            accepted.deliveries[0].delivered_at, datetime(2026, 11, 1, 6, 45, tzinfo=UTC)
        )
        self.assertIs(accepted.since.tzinfo, UTC)

        # 01:30 EDT (05:30Z) then 01:45 EDT (05:45Z) then 01:30 EST (06:30Z) is time order,
        # though the third reads earlier on the wall.
        ordered = ReportingRule(
            MHR, first_130, (Delivery(first_130), Delivery(first_145), Delivery(second_130))
        )
        self.assertEqual(len(ordered.deliveries), 3)
        with self.assertRaisesRegex(ValueError, "time order"):
            ReportingRule(
                MHR, first_130, (Delivery(first_130), Delivery(second_130), Delivery(first_145))
            )

        # One instant written in two zones is one instant; two folds of one wall time are two.
        with self.assertRaisesRegex(ValueError, "time order"):
            ReportingRule(
                MHR,
                first_130,
                (Delivery(second_130), Delivery(datetime(2026, 11, 1, 6, 30, tzinfo=UTC))),
            )
        two_folds = ReportingRule(MHR, first_130, (Delivery(first_130), Delivery(second_130)))
        self.assertEqual(len(two_folds.deliveries), 2)
        self.assertEqual(Delivery(second_130), Delivery(datetime(2026, 11, 1, 6, 30, tzinfo=UTC)))

    def test_a_directly_built_value_with_no_utc_instant_is_refused_by_name(self) -> None:
        # The datetime range ends at year 1 and year 9999 in UTC, so these two aware values
        # have no UTC form; each is refused as a ValueError naming its field.
        east = datetime(1, 1, 1, 1, 0, tzinfo=timezone(timedelta(hours=5)))
        west = datetime(9999, 12, 31, 22, 0, tzinfo=timezone(timedelta(hours=-5)))
        for label, value in (("year 1 at +05:00", east), ("year 9999 at -05:00", west)):
            with self.subTest(edge=label):
                with self.assertRaisesRegex(ValueError, "^delivered_at has no UTC instant"):
                    Delivery(value)
                with self.assertRaisesRegex(ValueError, "^since has no UTC instant"):
                    ReportingRule(MHR, value)

    def test_a_directly_built_rule_orders_deliveries_across_a_utc_midnight(self) -> None:
        # In Tokyo (+09:00) 08:30 on 2 July is 23:30Z on 1 July, and 00:30 on 3 July is 15:30Z
        # on 2 July: time order, though both the local and the UTC times of day run backwards.
        zone = ZoneInfo("Asia/Tokyo")
        first = Delivery(datetime(2026, 7, 2, 8, 30, tzinfo=zone))
        second = Delivery(datetime(2026, 7, 3, 0, 30, tzinfo=zone))
        accepted = ReportingRule(MHR, SINCE, (first, second))
        self.assertEqual(
            [item.delivered_at for item in accepted.deliveries],
            [datetime(2026, 7, 1, 23, 30, tzinfo=UTC), datetime(2026, 7, 2, 15, 30, tzinfo=UTC)],
        )
        with self.assertRaisesRegex(ValueError, "time order"):
            ReportingRule(MHR, SINCE, (second, first))

    def test_a_directly_built_delivery_must_be_aware(self) -> None:
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            Delivery(SINCE.replace(tzinfo=None))
        with self.assertRaisesRegex(TypeError, "must be a datetime"):
            Delivery("2026-07-01T00:00:00Z")  # type: ignore[arg-type]
        with self.assertRaisesRegex(TypeError, "reference must be a string"):
            Delivery(SINCE, 7)  # type: ignore[arg-type]


# *--- Refusals ---*


class ReportingLogRefusalTests(unittest.TestCase):
    """Every refusal is one ReportInputError line starting "reporting log", on both entry points."""

    def assert_refused(self, content: bytes, fragment: str = "", *, same: bool = True) -> str:
        """Assert parse_reporting_log and load_reporting_log both refuse; return the text.

        The two entry points give one message for a content refusal; only the size refusal,
        which read_bounded makes before parsing, may word itself differently.
        """
        messages = []
        with self.assertRaises(ReportInputError) as parsed:
            parse_reporting_log(content)
        messages.append(parsed.exception)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / LOG_NAME
            path.write_bytes(content)
            with self.assertRaises(ReportInputError) as loaded:
                load_reporting_log(path)
        messages.append(loaded.exception)
        for exc in messages:
            text = str(exc)
            self.assertIs(type(exc), ReportInputError)
            # A refusal raised through the inventory's field rules is renamed at the boundary.
            self.assertTrue(text.startswith("reporting log"), text)
            self.assertNotIn("\n", text)
            self.assertIn(fragment, text)
            self.assertLess(len(text), MAX_MESSAGE_CHARS)
        if same:
            self.assertEqual(str(messages[0]), str(messages[1]))
        return str(messages[0])

    def assert_each_refused(self, cases: dict[str, bytes], fragment: str = "") -> None:
        for label, content in cases.items():
            with self.subTest(case=label):
                self.assert_refused(content, fragment)

    # Bytes and structure

    def test_non_json_bytes_are_refused(self) -> None:
        text = EXAMPLE.read_text(encoding="utf-8")
        self.assert_each_refused(
            {
                "csv": b"ruleId,deliveredAt\nVER-TFR-MHR,2026-07-01T00:00:00Z\n",
                "empty": b"",
                "non-utf-8": b'{"name": "\xff\xfe"}',
                "nan": text.replace('"schemaVersion": 1', '"schemaVersion": NaN').encode(),
                "duplicate key": text.replace(
                    '"schemaVersion": 1,', '"schemaVersion": 1, "schemaVersion": 1,'
                ).encode(),
                "truncated": EXAMPLE.read_bytes()[:-10],
            },
            "reporting log must be a JSON document",
        )

    def test_a_root_that_is_not_an_object_is_refused(self) -> None:
        self.assert_each_refused(
            {"array": b"[]", "string": b'"reporting"', "number": b"1", "null": b"null"},
            "not an object",
        )

    def test_nesting_past_the_depth_bound_is_refused(self) -> None:
        message = self.assert_refused(with_root("name", nested_lists(16)))
        self.assertIn("exceeds a limit", message)
        self.assertIn("16", message)

    def test_content_over_the_byte_bound_is_refused_by_both_entry_points(self) -> None:
        content = EXAMPLE.read_bytes()
        oversize = content + b" " * (MAX_REPORTING_BYTES + 1 - len(content))
        message = self.assert_refused(oversize, str(MAX_REPORTING_BYTES), same=False)
        self.assertIn(str(len(oversize)), message)

    def test_a_directory_and_a_missing_file_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for path in (Path(directory), Path(directory) / "absent.json"):
                with self.subTest(path=path.name):
                    with self.assertRaises(ReportInputError) as caught:
                        load_reporting_log(path)
                    self.assertTrue(
                        str(caught.exception).startswith("reporting log cannot be read")
                    )

    # Root fields

    def test_schema_rules(self) -> None:
        self.assert_each_refused(
            {
                "missing": with_root("schema", MISSING),
                "int": with_root("schema", 1),
                "null": with_root("schema", None),
                "empty": with_root("schema", ""),
                "versioned": with_root("schema", "complyroll.reporting.v1"),
                "uppercase": with_root("schema", "COMPLYROLL.REPORTING"),
            },
            "reporting log: schema",
        )

    def test_an_inventory_is_refused_by_its_schema(self) -> None:
        message = self.assert_refused(EXAMPLE_INVENTORY.read_bytes())
        self.assertEqual(
            message,
            "reporting log: schema must be 'complyroll.reporting', got 'complyroll.inventory'",
        )

    def test_schema_version_rules(self) -> None:
        self.assert_each_refused(
            {
                "missing": with_root("schemaVersion", MISSING),
                "string": with_root("schemaVersion", "1"),
                "float": with_root("schemaVersion", 1.0),
                "bool": with_root("schemaVersion", True),
                "zero": with_root("schemaVersion", 0),
                "two": with_root("schemaVersion", 2),
            },
            "reporting log: schemaVersion",
        )

    def test_a_huge_schema_version_is_refused_without_being_echoed(self) -> None:
        message = self.assert_refused(with_root("schemaVersion", 10**4000), "schemaVersion")
        self.assertNotIn("0000", message)

    def test_name_rules(self) -> None:
        self.assert_each_refused(
            {
                "missing": with_root("name", MISSING),
                "int": with_root("name", 7),
                "empty": with_root("name", ""),
                "leading space": with_root("name", " log"),
                "control": with_root("name", "log\x07"),
                "over 128": with_root("name", "n" * 129),
            },
            "reporting log: name",
        )

    def test_unknown_keys_are_refused_at_every_level(self) -> None:
        payload = example()
        payload["rules"][1]["until"] = "2026-12-01T00:00:00Z"
        delivery = example()
        delivery["rules"][0]["deliveries"][2]["recipients"] = ["agency"]
        cases = {
            "root": (with_root("extra", 1), "reporting log: unknown key 'extra'"),
            "rule": (encoded(payload), "reporting log rules[1]: unknown key 'until'"),
            "delivery": (
                encoded(delivery),
                "reporting log rules[0].deliveries[2]: unknown key 'recipients'",
            ),
        }
        for label, (content, fragment) in cases.items():
            with self.subTest(level=label):
                self.assert_refused(content, fragment)

    def test_rules_rules(self) -> None:
        self.assert_each_refused(
            {
                "missing": with_root("rules", MISSING),
                "object": with_root("rules", {}),
                "null": with_root("rules", None),
                "string": with_root("rules", MHR),
            },
            "reporting log: rules",
        )

    def test_a_rule_that_is_not_an_object_is_refused(self) -> None:
        self.assert_each_refused(
            {
                "string": document([MHR]),
                "list": document([[MHR]]),
                "null": document([None]),
            },
            "reporting log rules[0]: the rule must be an object",
        )

    # Rule fields

    def test_rule_id_must_be_one_of_the_two_reporting_rules(self) -> None:
        cases = {
            "missing": (with_rule("ruleId", MISSING), "ruleId is required"),
            "int": (with_rule("ruleId", 1), "ruleId must be a JSON string"),
            "coverage rule": (with_rule("ruleId", "VDR-TFR-MVX"), "got 'VDR-TFR-MVX'"),
            "evaluation rule": (with_rule("ruleId", "VER-TFR-EVU"), "got 'VER-TFR-EVU'"),
            "lowercase": (with_rule("ruleId", "ver-tfr-mhr"), "got 'ver-tfr-mhr'"),
            "padded": (with_rule("ruleId", " VER-TFR-MHR"), "got ' VER-TFR-MHR'"),
            "empty": (with_rule("ruleId", ""), "got ''"),
        }
        for label, (content, fragment) in cases.items():
            with self.subTest(case=label):
                message = self.assert_refused(content, fragment)
                self.assertTrue(message.startswith("reporting log rules[0]: ruleId"), message)
        message = self.assert_refused(with_rule("ruleId", "VER-TFR-HLO"))
        self.assertEqual(
            message,
            "reporting log rules[0]: ruleId must be VER-TFR-MHR or VER-TFR-MRH, got 'VER-TFR-HLO'",
        )

    def test_a_long_rule_id_is_quoted_cut(self) -> None:
        message = self.assert_refused(with_rule("ruleId", "X" * 5000))
        self.assertIn("X" * 60 + "...", message)
        self.assertNotIn("X" * 61, message)

    def test_a_repeated_rule_is_refused(self) -> None:
        cases = {
            "adjacent": document([rule(MHR), rule(MHR)]),
            "apart": document([rule(MHR), rule(MRH), rule(MHR)]),
        }
        expected = {
            "adjacent": "reporting log rules[1]: ruleId repeats rules[0]",
            "apart": "reporting log rules[2]: ruleId repeats rules[0]",
        }
        for label, content in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self.assert_refused(content), expected[label])

    def test_since_is_required_on_every_listed_rule(self) -> None:
        cases = {
            "missing": (with_rule("since", MISSING, index=1), "rules[1]: since is required"),
            "null": (with_rule("since", None), "rules[0]: since must be a JSON string"),
            "int": (with_rule("since", 20260701), "rules[0]: since must be a JSON string"),
        }
        for label, (content, fragment) in cases.items():
            with self.subTest(case=label):
                self.assert_refused(content, fragment)

    def test_instant_rules_hold_at_since_and_delivered_at(self) -> None:
        bad = {
            "basic": "20260701T000000Z",
            "space separated": "2026-07-01 00:00:00Z",
            "no zone": "2026-07-01T00:00:00",
            "date only": "2026-07-01",
            "lowercase z": "2026-07-01T00:00:00z",
            "impossible day": "2026-02-30T00:00:00Z",
            "leap second": "2026-12-31T23:59:60Z",
            "padded": " 2026-07-01T00:00:00Z ",
            "before 1970": "1969-12-31T23:59:59Z",
            "after 9000": "9001-01-01T00:00:00Z",
            "year 9999 west": "9999-12-31T23:59:59-01:00",
        }
        sites = {
            "since": (lambda value: with_rule("since", value), "rules[0]: since"),
            "deliveredAt": (
                lambda value: with_delivery("deliveredAt", value),
                "rules[0].deliveries[0]: deliveredAt",
            ),
        }
        for site, (build, fragment) in sites.items():
            with self.subTest(site=site):
                self.assert_each_refused(
                    {label: build(value) for label, value in bad.items()}, fragment
                )

    def test_an_out_of_range_instant_names_the_year_window(self) -> None:
        message = self.assert_refused(with_rule("since", "9001-01-01T00:00:00Z"))
        self.assertIn("must fall in the years 1970 through 9000 UTC", message)

    def test_an_overlong_instant_is_refused_without_being_quoted(self) -> None:
        message = self.assert_refused(with_delivery("deliveredAt", "2" * 65))
        self.assertIn("at most 64 characters", message)
        self.assertNotIn("2222", message)

    # Deliveries

    def test_deliveries_must_be_an_array_of_objects(self) -> None:
        cases = {
            "object": (with_rule("deliveries", {}), "rules[0]: deliveries must be an array"),
            "string": (with_rule("deliveries", "x"), "rules[0]: deliveries must be an array"),
            "scalar item": (
                with_rule("deliveries", ["2026-07-02T00:00:00Z"]),
                "rules[0].deliveries[0]: the delivery must be an object",
            ),
        }
        for label, (content, fragment) in cases.items():
            with self.subTest(case=label):
                self.assert_refused(content, fragment)

    def test_more_than_the_delivery_bound_is_refused(self) -> None:
        content = document([rule(deliveries=deliveries(MAX_REPORTING_DELIVERIES + 1))])
        self.assertLessEqual(len(content), MAX_REPORTING_BYTES)
        message = self.assert_refused(content)
        self.assertEqual(
            message,
            "reporting log rules[0]: deliveries holds 10001 entries; maximum is 10000",
        )

    def test_delivered_at_is_required(self) -> None:
        self.assert_refused(
            with_delivery("deliveredAt", MISSING), "deliveries[0]: deliveredAt is required"
        )
        self.assert_refused(
            with_delivery("deliveredAt", None), "deliveries[0]: deliveredAt must be a JSON string"
        )

    def test_a_delivery_before_since_is_refused(self) -> None:
        content = document(
            [
                rule(
                    deliveries=[
                        {"deliveredAt": SINCE_TEXT},
                        {"deliveredAt": "2026-06-30T23:59:59Z"},
                    ]
                )
            ]
        )
        self.assertEqual(
            self.assert_refused(content),
            "reporting log rules[0].deliveries[1]: deliveredAt 2026-06-30T23:59:59Z is before "
            "the rule's since 2026-07-01T00:00:00Z; a delivery before the obligation began is "
            "not a cycle of it",
        )

    def test_a_delivery_before_since_is_compared_as_an_instant(self) -> None:
        # 2026-07-01T01:00:00+02:00 is 2026-06-30T23:00:00Z, before since.
        content = document([rule(deliveries=[{"deliveredAt": "2026-07-01T01:00:00+02:00"}])])
        self.assert_refused(content, "deliveredAt 2026-06-30T23:00:00Z is before")

    def test_two_deliveries_at_one_instant_are_refused(self) -> None:
        cases = {
            "same text": [
                {"deliveredAt": "2026-07-02T00:00:00Z"},
                {"deliveredAt": "2026-07-03T00:00:00Z", "reference": "a"},
                {"deliveredAt": "2026-07-02T00:00:00Z", "reference": "b"},
            ],
            "two offsets of one instant": [
                {"deliveredAt": "2026-07-02T00:00:00Z"},
                {"deliveredAt": "2026-07-03T00:00:00Z"},
                {"deliveredAt": "2026-07-01T20:00:00-04:00"},
            ],
        }
        for label, items in cases.items():
            with self.subTest(case=label):
                self.assertEqual(
                    self.assert_refused(document([rule(deliveries=items)])),
                    "reporting log rules[0].deliveries[2]: deliveredAt is the same instant as "
                    "rules[0].deliveries[0]",
                )
        near = [{"deliveredAt": "2026-07-02T00:00:00Z"}, {"deliveredAt": "2026-07-02T00:00:00.5Z"}]
        (item,) = parse_reporting_log(document([rule(deliveries=near)])).rules
        self.assertEqual(len(item.deliveries), 2)

    def test_one_instant_under_two_rules_is_two_deliveries(self) -> None:
        stamp = [{"deliveredAt": "2026-07-02T00:00:00Z"}]
        log = parse_reporting_log(
            document([rule(MHR, deliveries=stamp), rule(MRH, deliveries=stamp)])
        )
        self.assertEqual([len(item.deliveries) for item in log.rules], [1, 1])

    def test_reference_rules(self) -> None:
        cases = {
            "int": (with_delivery("reference", 7), "reference must be a JSON string"),
            "list": (with_delivery("reference", ["a"]), "reference must be a JSON string"),
            "blank": (with_delivery("reference", "   "), "reference must not be blank"),
            "over 512": (
                with_delivery("reference", "r" * (MAX_REFERENCE_CHARS + 1)),
                "reference",
            ),
        }
        for label, (content, fragment) in cases.items():
            with self.subTest(case=label):
                message = self.assert_refused(content, fragment)
                self.assertTrue(message.startswith("reporting log rules[0].deliveries[0]:"))

    def test_a_prohibited_code_point_in_a_reference_is_named_not_echoed(self) -> None:
        for label, text in PROHIBITED_TEXT.items():
            with self.subTest(case=label):
                message = self.assert_refused(with_delivery("reference", text), "reference")
                self.assertNotIn(text, message)

    def test_an_over_cap_reference_is_refused_without_being_quoted(self) -> None:
        message = self.assert_refused(with_delivery("reference", "q" * 100_000))
        self.assertNotIn("q" * 100, message)


if __name__ == "__main__":
    unittest.main()
