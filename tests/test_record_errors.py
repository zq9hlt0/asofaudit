import tempfile
import unittest
from pathlib import Path

from asofaudit import AuditError, audit

GOOD = {
    "history": "version_id,entity_id,feature,event_at,known_at\n"
    "v1,e,f,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z\n",
    "requests": "request_id,entity_id,prediction_at\nr1,e,2026-01-02T00:00:00Z\n",
    "selections": "request_id,feature,version_id\nr1,f,v1\n",
}


class RecordErrorTests(unittest.TestCase):
    def message(self, kind, extra):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name, text in GOOD.items():
                path = Path(directory) / (name + ".csv")
                data = text + (extra if name == kind else "")
                path.write_bytes(data.encode("utf-8", "surrogateescape"))
                paths.append(path)
            with self.assertRaises(AuditError) as caught:
                audit(*paths, features=["f"])
        return str(caught.exception)

    def test_bad_record_is_located_without_its_contents(self):
        t = "2026-01-01T00:00:00Z"
        cases = [
            (
                "history",
                "secret,e,f,soon,%s\n" % t,
                "history record 2: event_at: timestamp",
            ),
            (
                "history",
                "secret,e,f,%s,soon\n" % t,
                "history record 2: known_at: timestamp",
            ),
            (
                "history",
                "v1,e,g,%s,%s\n" % (t, t),
                "history record 2: version_id repeats",
            ),
            (
                "history",
                "v2,e,f,%s,%s\n" % (t, t),
                "history record 2: entity_id, feature",
            ),
            ("history", '"secret"x,e,f,%s,%s\n' % (t, t), "history record 2: "),
            (
                "requests",
                "secret,e,soon\n",
                "requests record 2: prediction_at: timestamp",
            ),
            ("requests", "r1,e,%s\n" % t, "requests record 2: request_id repeats"),
            (
                "selections",
                "r1,f,v1\n",
                "selections record 2: request_id and feature repeat",
            ),
            (
                "selections",
                "secret,f,\n",
                "selections record 2: selection has an unknown request",
            ),
            (
                "selections",
                "r1,secret,\n",
                "selections record 2: selection has an unrequested",
            ),
            (
                "history",
                "v2,e,\udcff,%s,%s\n" % (t, t),
                "history record 2: not valid UTF-8",
            ),
            ("requests", "r2,\udcc3,%s\n" % t, "requests record 2: not valid UTF-8"),
            ("selections", "r1,f,\udcff\n", "selections record 2: not valid UTF-8"),
            ("selections", "r1,f,secret\x00\n", "selections record 2: "),
        ]
        for kind, extra, expected in cases:
            with self.subTest(expected=expected):
                message = self.message(kind, extra)
                self.assertTrue(message.startswith(expected), message)
                self.assertNotIn("secret", message)

    def test_non_utf8_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "history.csv"
            path.write_bytes(b"version_id,\xff\n")
            with self.assertRaisesRegex(AuditError, "history header: not valid UTF-8"):
                audit(path, path, path, features=["f"])


if __name__ == "__main__":
    unittest.main()
