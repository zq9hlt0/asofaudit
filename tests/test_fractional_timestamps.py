"""Exact documented fractional grammar, including Python 3.9/3.10."""

import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from asofaudit import AuditError, audit
from asofaudit.cli import main
from asofaudit.core import instant


class FractionalTimestampTests(unittest.TestCase):
    def test_all_fraction_lengths_and_offsets_match_integer_oracle(self):
        for digits in ("5", "25", "123", "1234", "12345", "123456", "0", "00001"):
            expected = int(digits) * 10 ** (6 - len(digits))
            for clock, offset in (
                ("00:00:00", "Z"),
                ("01:30:00", "+01:30"),
                ("00:00:00", "-00:00"),
                ("23:00:00", "-01:00"),
            ):
                day = "1969-12-31" if clock == "23:00:00" else "1970-01-01"
                with self.subTest(digits=digits, offset=offset):
                    self.assertEqual(
                        instant(day + "T" + clock + "." + digits + offset), expected
                    )
            self.assertEqual(
                instant("1969-12-31T23:59:59." + digits + "Z"), expected - 1_000_000
            )

    def test_fraction_spelling_equivalence_and_precision_not_rounding(self):
        for text, expected in (
            ("1", 100000),
            ("01", 10000),
            ("001", 1000),
            ("0001", 100),
            ("00001", 10),
            ("000001", 1),
        ):
            with self.subTest(text=text):
                self.assertEqual(instant("1970-01-01T00:00:00." + text + "Z"), expected)
        spellings = ["5", "50", "500", "5000", "50000", "500000"]
        self.assertEqual(
            {instant("1970-01-01T00:00:00." + value + "Z") for value in spellings},
            {500000},
        )

    def test_utc_year_boundaries_and_nonfractional_controls(self):
        day_us = 86400 * 1_000_000
        self.assertEqual(instant("0001-01-01T00:00:00.1Z"), -719162 * day_us + 100000)
        self.assertEqual(
            instant("9999-12-31T23:59:59.12345Z"),
            2932896 * day_us + 86399 * 1_000_000 + 123450,
        )
        self.assertEqual(instant("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(instant("1970-01-01T01:30:00+01:30"), 0)
        for text in ("0001-01-01T00:00:00.5+01:00", "9999-12-31T23:59:59.5-01:00"):
            with self.assertRaises(AuditError):
                instant(text)

    def test_invalid_grammar_is_not_normalized_into_acceptance(self):
        for text in (
            "1970-01-01T00:00:00.Z",
            "1970-01-01T00:00:00.1234567Z",
            "1970-01-01T00:00:00,5Z",
            "1970-01-01T00:00:00.5",
            "1970-01-01T00:00:00.5+00:60",
            "1970-01-01T24:00:00.5Z",
            "1970-01-01T00:00:60.5Z",
            "1970-02-30T00:00:00.5Z",
            "1970-01-01T00:00:00.５Z",
            "1970-01-01T00:00:00.5Z\n",
        ):
            with self.subTest(text=text), self.assertRaises(AuditError):
                instant(text)

    def paths(self, root, digits, selected):
        stamp = "1970-01-01T00:00:00." + digits + "Z"
        paths = []
        for name, header, rows in (
            (
                "history",
                ["version_id", "entity_id", "feature", "event_at", "known_at"],
                [
                    ("old", "e", "f", "1970-01-01T00:00:00Z", stamp),
                    ("equal", "e", "f", stamp, stamp),
                ],
            ),
            (
                "requests",
                ["request_id", "entity_id", "prediction_at"],
                [("r", "e", stamp)],
            ),
            (
                "selections",
                ["request_id", "feature", "version_id"],
                [("r", "f", selected)],
            ),
        ):
            path = root / (name + ".csv")
            with path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(header)
                writer.writerows(rows)
            paths.append(path)
        return paths

    def test_full_manifests_preserve_equality_strictness_age_and_receipts(self):
        import hashlib

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scratch = root / "scratch"
            scratch.mkdir()
            for digits in ("5", "25", "123", "1234", "12345", "123456"):
                paths = self.paths(root, digits, "equal")
                options = dict(features=["f"], examples=1, temp_dir=scratch)
                report = audit(*paths, **options)
                self.assertTrue(report["ok"])
                self.assertEqual(report["expected_missing"], 0)
                for role, path in zip(("history", "requests", "selections"), paths):
                    self.assertEqual(
                        report["inputs"][role]["sha256"],
                        hashlib.sha256(path.read_bytes()).hexdigest(),
                    )
                strict = audit(*paths, strict_event_before=True, **options)
                self.assertEqual(strict["reasons"], {"event_at_prediction": 1})
                self.assertEqual(strict["examples"][0]["expected_version"], "old")
                zero = audit(*paths, strict_event_before=True, max_age_us=0, **options)
                self.assertEqual(zero["expected_missing"], 1)
                paths = self.paths(root, digits, "old")
                exact_age = int(digits) * 10 ** (6 - len(digits))
                boundary = audit(
                    *paths,
                    strict_event_before=True,
                    feature_max_age_us={"f": exact_age},
                    **options,
                )
                self.assertTrue(boundary["ok"])
                expired = audit(
                    *paths,
                    strict_event_before=True,
                    feature_max_age_us={"f": exact_age - 1},
                    **options,
                )
                self.assertEqual(expired["reasons"], {"expired": 1})
                self.assertEqual(list(scratch.iterdir()), [])

    def test_equivalent_fraction_spellings_reject_duplicate_source_ties(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = self.paths(Path(directory), "5", "equal")
            with paths[0].open("a", newline="", encoding="utf-8") as stream:
                csv.writer(stream).writerow(
                    [
                        "tie",
                        "e",
                        "f",
                        "1970-01-01T01:00:00.50000+01:00",
                        "1969-12-31T23:00:00.5000-01:00",
                    ]
                )
            with self.assertRaises(AuditError):
                audit(*paths, features=["f"])

    def test_cli_all_fraction_lengths_have_complete_audit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            for digits in ("5", "25", "123", "1234", "12345", "123456"):
                paths = self.paths(Path(directory), digits, "equal")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = main([*map(str, paths), "--feature", "f"])
                with self.subTest(digits=digits):
                    self.assertEqual(code, 0)
                    self.assertTrue(json.loads(out.getvalue())["ok"])
                    self.assertEqual(err.getvalue(), "")
