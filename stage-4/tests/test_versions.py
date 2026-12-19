import unittest

from app import versions


class TestVersions(unittest.TestCase):
    def assertOrder(self, eco: str, ordered: list[str]):
        for i in range(len(ordered)):
            self.assertEqual(versions.compare(eco, ordered[i], ordered[i]), 0)
            self.assertFalse(versions.older(eco, ordered[i], ordered[i]))
            for j in range(i + 1, len(ordered)):
                a, b = ordered[i], ordered[j]
                self.assertEqual(versions.compare(eco, a, b), -1, f"{eco}: expected {a} < {b}")
                self.assertEqual(versions.compare(eco, b, a), 1, f"{eco}: expected {b} > {a}")
                self.assertTrue(versions.older(eco, a, b))
                self.assertFalse(versions.older(eco, b, a))
                self.assertNotEqual(versions.canon(eco, a), versions.canon(eco, b))
        self.assertEqual(sorted(reversed(ordered), key=lambda v: versions.sort_key(eco, v)), ordered)

    def assertSame(self, eco: str, items: list[str]):
        for a in items:
            for b in items:
                self.assertEqual(versions.compare(eco, a, b), 0, f"{eco}: expected {a} == {b}")
                self.assertEqual(versions.canon(eco, a), versions.canon(eco, b))
                self.assertEqual(versions.sort_key(eco, a), versions.sort_key(eco, b))
                self.assertFalse(versions.older(eco, a, b))

    def assertInvalid(self, eco: str, bad_values: list):
        for v in bad_values:
            with self.assertRaises(ValueError, msg=f"{eco}: expected invalid {v!r}"):
                versions.parse(eco, v)

    def test_ecosystems_constant(self):
        self.assertEqual(versions.ECOSYSTEMS, ("plain", "wren", "heron", "crane"))

    def test_common_invalid_and_length_cap(self):
        for eco in versions.ECOSYSTEMS:
            self.assertInvalid(eco, [None, 123, 1.2, b"1.0.0", [], {}, True, ""])
        self.assertInvalid("pip", ["1.0.0"])
        self.assertInvalid(None, ["1.0.0"])

        # Exactly 64 chars valid vs 65 chars invalid
        wren_64 = "1.0.0+" + ("a" * 58)
        self.assertEqual(len(wren_64), 64)
        versions.parse("wren", wren_64)
        self.assertInvalid("wren", [wren_64 + "a"])

        crane_64 = "1." + ("a" * 62)
        self.assertEqual(len(crane_64), 64)
        versions.parse("crane", crane_64)
        self.assertInvalid("crane", [crane_64 + "a"])

        # > 64 chars for plain and heron
        self.assertInvalid("plain", ["1.0.0" + "0" * 60])
        self.assertInvalid("heron", ["1.0.0.0.0" + " " * 56])

    def test_plain_order_and_validation(self):
        self.assertOrder("plain", ["0.0.0", "0.0.1", "0.1.0", "1.9.0", "1.10.0", "999999999.0.0"])
        self.assertInvalid(
            "plain",
            [
                "1",
                "1.2",
                "1.2.3.4",
                "01.2.3",
                "1.02.3",
                "1.2.03",
                "1.2.3-rc.1",
                "1.2.3+b1",
                "1000000000.0.0",
                "1.2.3\n",
                " 1.2.3",
                "v1.2.3",
            ],
        )

    def test_wren_order_canon_and_validation(self):
        # Spec: numeric pre-release identifier is NEWER than alphanumeric!
        self.assertOrder(
            "wren",
            [
                "1.0.0-0a",
                "1.0.0-alpha",
                "1.0.0-alpha.beta",
                "1.0.0-alpha.0",
                "1.0.0-alpha.1",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0-rc.2+exp.7",
                "1.0.0-1",
                "1.0.0-2",
                "1.0.0-10",
                "1.0.0",
                "1.4.0",
                "2.0.0-rc.1",
                "2.0.0",
            ],
        )
        # Shorter prefix is older
        self.assertOrder("wren", ["1.0.0-a", "1.0.0-a.b", "1.0.0-a.b.1"])
        # Build metadata ignored
        self.assertSame("wren", ["1.4.0", "1.4.0+exp.7", "1.4.0+001.2026"])
        self.assertSame("wren", ["1.4.0-rc.2", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+build-1"])
        # Hyphen allowed in identifiers
        versions.parse("wren", "1.0.0--")
        versions.parse("wren", "1.0.0-rc-1.01a+build-01.00")

        self.assertInvalid(
            "wren",
            [
                "1.0",
                "1.0.0.0",
                "01.0.0",
                "1.0.0-01",
                "1.0.0-a.00",
                "1.0.0-1234567890",
                "1.0.0-",
                "1.0.0+",
                "1.0.0-a..b",
                "1.0.0-.a",
                "1.0.0-a.",
                "1.0.0+a..b",
                "1.0.0+a+b",
                "1.0.0-a_b",
            ],
        )
        versions.parse("wren", "1.0.0+b-a")

    def test_heron_order_canon_and_validation(self):
        self.assertOrder(
            "heron",
            [
                "0.9",
                "1.4.2",
                "2.0.dev0",
                "2.0.dev1",
                "2.0a0",
                "2.0a1",
                "2.0a10",
                "2.0b0",
                "2.0rc0",
                "2.0rc1",
                "2.0",
                "2.0.post0",
                "2.0.post3",
                "2.0.post10",
                "2.0.0.0.1",
                "3.1.dev0",
                "9.0",
                "1!0.1.dev0",
                "1!0.1",
                "1!0.3",
                "2!0",
            ],
        )
        self.assertSame("heron", ["2", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "0!2", "0!2.0.0"])
        self.assertSame("heron", ["2.0rc1", "2.0.0rc1", "0!2.0.0.0rc1"])
        self.assertInvalid(
            "heron",
            [
                "1.2.3.4.5.6",
                "2.0rc1.post1",
                "2.0a1b1",
                "2.0.a1",
                "2.0post1",
                "2.0dev1",
                "2.0rc01",
                "01!1.0",
                "1!2!3",
                "1.02",
                "1.0-rc1",
                "!1.0",
                "1.",
                ".1",
                "1000000000.0",
            ],
        )

    def test_crane_order_canon_and_validation(self):
        self.assertOrder(
            "crane",
            [
                "0~",
                "0",
                "0a",
                "0.1",
                "1.0~~",
                "1.0~~a",
                "1.0~rc1-1",
                "1.0~rc1-2",
                "1.0-0",
                "1.0-1",
                "1.0A",
                "1.0Z",
                "1.0a",
                "1.0z",
                "1.0.",
                "1.0+",
                "1.0+dfsg.1",
                "1.2-3",
                "1.10+dfsg.1",
                "2:0.9~rc1-1",
                "2:0.9-1",
            ],
        )
        self.assertSame("crane", ["1.2", "1.2-0", "0:1.2", "0:1.2-00", "1.02-00"])
        self.assertSame("crane", ["1~", "1~0", "1~00", "0:1~-0"])
        self.assertSame("crane", ["0", "00", "0:0-0", "0:000-000"])
        # Non-digit character order: '~' < end < letters < '.' < '+'
        self.assertOrder("crane", ["1~", "1", "1A", "1a", "1.", "1+"])
        self.assertOrder("crane", ["1.0~", "1.0", "1.0A", "1.0a", "1.0.", "1.0+"])
        # Revision starting with non-digit
        self.assertOrder("crane", ["1.0-~rc1", "1.0-0", "1.0-a1"])
        # Leading zeros allowed up to 9 digits
        self.assertSame("crane", ["000000001.000000002", "1.2"])
        self.assertInvalid(
            "crane",
            [
                "a1.0",
                ".1",
                "~1",
                "1234567890",
                "1.1234567890",
                "1-1234567890",
                "01:1.0",
                "1000000000:1.0",
                "1.0-",
                "1.0-1-2",
                "1:2:3",
                "1.0_1",
                "1.0 1",
                ":1.0",
                "",
            ],
        )

    def test_in_ranges(self):
        ranges = [{"introduced": "1.0~rc1-1", "fixed": "1.0-1"}]
        self.assertFalse(versions.in_ranges("crane", "0.9", ranges))
        self.assertTrue(versions.in_ranges("crane", "1.0~rc1-1", ranges))
        self.assertTrue(versions.in_ranges("crane", "1.0-0", ranges))
        self.assertFalse(versions.in_ranges("crane", "1.0-1", ranges))

        open_intro = [{"introduced": None, "fixed": "2.0.0"}]
        self.assertTrue(versions.in_ranges("heron", "2.0rc1", open_intro))
        self.assertFalse(versions.in_ranges("heron", "2.0", open_intro))
        self.assertFalse(versions.in_ranges("heron", "2.0.post1", open_intro))

        open_fixed = [{"introduced": "1.0.0-1", "fixed": None}]
        self.assertFalse(versions.in_ranges("wren", "1.0.0-alpha", open_fixed))
        self.assertTrue(versions.in_ranges("wren", "1.0.0-1+meta", open_fixed))
        self.assertTrue(versions.in_ranges("wren", "1.0.0", open_fixed))


if __name__ == "__main__":
    unittest.main()
