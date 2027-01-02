# SPDX-License-Identifier: Apache-2.0
"""BD one-line address derivation for Meta ct/st/zp.

The parser lives in the WooCommerce snippet (single-file deploy). These
tests extract its district/area maps from the PHP source and mirror the
matching rules, so map edits that break the examples fail here.
"""
import pathlib
import re
import unittest

PHP = (pathlib.Path(__file__).resolve().parent.parent
       / "integrations" / "woocommerce" / "pytracking-woocommerce.php").read_text()


def _map(name):
    block = re.search(r"\$" + name + r" = array\((.*?)\n        \);", PHP, re.S).group(1)
    return block


DISTRICTS = dict(re.findall(r"'([^']+)' => '([a-z]+)'", _map("districts")))
AREAS = {k: (v[0], v[1], v[2]) for k, v in
         ((m[0], m[1:]) for m in re.findall(
             r"'([^']+)' => array\('([a-z ]+)', '([a-z]+)', '(\d*)'\)", _map("areas")))}


def derive(address):
    hay = " " + re.sub(r"\s+", " ", address.lower()) + " "
    out, district, division = {}, "", ""
    for name in sorted(AREAS, key=len, reverse=True):
        if re.search(r"(?<![a-z])" + re.escape(name) + r"(?![a-z])", hay):
            out["ct"], district = AREAS[name][0], AREAS[name][1]
            if AREAS[name][2]:
                out["zp"] = AREAS[name][2]
            break
    if not district:
        for name in sorted(DISTRICTS, key=len, reverse=True):
            if re.search(r"(?<![a-z])" + re.escape(name) + r"(?![a-z])", hay):
                district, division = name, DISTRICTS[name]
                break
    elif district in DISTRICTS:
        division = DISTRICTS[district]
    if "ct" not in out and district:
        out["ct"] = district if re.fullmatch(r"[a-z ]+", district) else division
    if division:
        out["st"] = division
    explicit = ""
    m = re.search(r"(?:post\s*code|postcode|zip)\s*[:\-]?\s*(\d{4})\b", address, re.I)
    if m:
        explicit = m.group(1)
    elif re.search(r"(?:^|[,\s])(\d{4})\s*$", address.strip()):
        explicit = re.search(r"(?:^|[,\s])(\d{4})\s*$", address.strip()).group(1)
    elif district or "ct" in out:
        m = re.search(r"[,\s](\d{4})(?=[,\s]|$)(?!\s*(?:road|rd|house|block|sector|avenue|lane|floor|holding))",
                      address, re.I)
        if m:
            explicit = m.group(1)
    if explicit and explicit[0] != "0":
        out["zp"] = explicit
    return out


class BdAddressTests(unittest.TestCase):
    def test_maps_present_in_snippet(self):
        self.assertIn("derive_bd_address_fields", PHP)
        self.assertGreaterEqual(len([d for d in DISTRICTS if d.isascii()]), 64)
        self.assertEqual(AREAS["savar"], ("savar", "dhaka", "1340"))
        # Multi-postcode areas must not guess.
        self.assertEqual(AREAS["mirpur"][2], "")
        self.assertEqual(AREAS["dhanmondi"][2], "")

    def test_savar_address(self):
        self.assertEqual(derive("House 12, Road 5, Thana Road, Savar, Dhaka"),
                         {"ct": "savar", "st": "dhaka", "zp": "1340"})

    def test_explicit_trailing_postcode_wins(self):
        self.assertEqual(derive("Mirpur 10, Dhaka 1216"),
                         {"ct": "mirpur", "st": "dhaka", "zp": "1216"})

    def test_labelled_postcode_overrides_area(self):
        self.assertEqual(derive("Savar, Dhaka, Post Code: 1341")["zp"], "1341")

    def test_ambiguous_area_no_guessed_postcode(self):
        out = derive("House 7, Dhanmondi, Dhaka")
        self.assertEqual(out, {"ct": "dhanmondi", "st": "dhaka"})

    def test_road_number_not_postcode(self):
        out = derive("1234 Road, Uttara, Dhaka")
        self.assertEqual(out["zp"], "1230")

    def test_district_division_and_sadar_postcode(self):
        self.assertEqual(derive("Village X, Cumilla Sadar, Cumilla"),
                         {"ct": "cumilla", "st": "chattogram", "zp": "3500"})

    def test_bangla_script_address(self):
        self.assertEqual(derive("থানা রোড, সাভার, ঢাকা"),
                         {"ct": "savar", "st": "dhaka", "zp": "1340"})

    def test_unknown_address_yields_nothing(self):
        self.assertEqual(derive("Near the big banyan tree, beside market"), {})


if __name__ == "__main__":
    unittest.main()
