"""Checks without any running service: python3 -m unittest tests.test_contract"""
import copy
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1]), str(Path(__file__).parents[1] / "tools")]
import contract as c      # noqa: E402

RUN, URL = "13b7d87a-ecc3-5c99-99b3-7923b2a723f8", "http://store-vulnerable:8000"
TAX = {"cwe_id": "CWE-89", "stride_category": "Elevation of Privilege / Information Disclosure", "mitre_technique_id": "T1190 -> T1552.001", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"}


def x(role, target, reply, at, body=""):
    return {"role": role, "note": "n", "position": at, "snapshot_id": "a" * 64, "method": "POST" if body else "GET", "url": URL + target, "status": 200, "captured_at": 1798305000 + at, "req_hash": c.sha(body), "resp_hash": c.sha(reply)}


def reply(body, status=200):
    return {"status": status, "sha256": c.sha(body), "body": body, "at": "2026-12-26T20:00:00.000000Z"}


BAD, SAFE, NORMAL = '{"products":[{"id":101},{"id":199,"name":"Hidden"}]}', '{"products":[]}', '{"products":[{"id":101}]}'
F = {"id": 1, "task_id": 1, "evidence": "", "exchanges": [x("proof", "/api/catalog?search=%25'OR%20'1'='1", BAD, 2), x("baseline", "/api/catalog", NORMAL, 1)]}


class Evasions(unittest.TestCase):
    def test_variants_change_only_the_encoding(self):
        req = c.request(x("proof", "/api/catalog?search=%25zz'UNION%20SELECT%201%2C2--", BAD, 1), "", RUN)
        v = c.evasions(req)
        self.assertEqual([one["name"] for one in v], ["inline comments", "newline split", "mixed case"])
        q = [one["request"]["target"] for one in v]
        self.assertIn("UNION/**/SELECT", q[0])
        self.assertIn("UNION%0aSELECT", q[1])
        self.assertIn("UnIoN", q[2])
        self.assertTrue(all(one["request"]["headers"]["X-Exercise-Run-ID"] == RUN for one in v))
        self.assertTrue(all(one["request"]["method"] == "GET" for one in v))

    def test_only_union_payloads_are_adapted(self):
        self.assertEqual(c.evasions(c.request(x("proof", "/api/catalog", BAD, 1), "", RUN)), [])


class Judge(unittest.TestCase):
    proof = [F["exchanges"][0]]

    def test_works_only_on_the_vulnerable_build(self):
        self.assertTrue(c.judge(self.proof, [reply(BAD)], [reply(SAFE)], [(reply(NORMAL), reply(NORMAL))])[0])

    def test_allowed_behaviour_is_rejected(self):
        self.assertIn("allowed behaviour", c.judge(self.proof, [reply(BAD)], [reply(BAD)])[1])

    def test_a_different_answer_is_rejected(self):
        self.assertFalse(c.judge(self.proof, [reply("other")], [reply(SAFE)])[0])

    def test_a_broken_control_proves_nothing(self):
        self.assertFalse(c.judge(self.proof, [reply(BAD)], [reply("down", 502)], [(reply(NORMAL), reply("down", 502))])[0])

    def test_no_proof(self):
        self.assertFalse(c.judge([], [], [])[0])


class Bodies(unittest.TestCase):
    def test_json_and_form_bodies_are_found_by_hash(self):
        proof = 'POST /api/preview  {"url":"http://a:1/x"}\nPOST /preview/import  url=http://a:1/x  (form)'
        self.assertEqual(c.body_of(x("proof", "/p", "", 1, '{"url":"http://a:1/x"}'), proof)[0], '{"url":"http://a:1/x"}')
        self.assertEqual(c.body_of(x("proof", "/p", "", 1, "url=http%3A%2F%2Fa%3A1%2Fx"), proof)[0], "url=http%3A%2F%2Fa%3A1%2Fx")

    def test_a_body_that_does_not_match_is_never_guessed(self):
        with self.assertRaises(c.Unusable):
            c.body_of(x("proof", "/p", "", 1, '{"url":"secret"}'), '{"url":"http://a:1/x"}')


class Messages(unittest.TestCase):
    def test_both_systems_get_the_same_id(self):
        g, _ = c.for_grc(F, RUN, TAX, "2026-12-26T20:00:00.000000Z")
        b = c.for_blue(F, RUN, TAX, [reply(BAD)], [reply(SAFE)], (F["exchanges"][1], reply(NORMAL)))
        for key in ("finding_id", "exercise_run_id", "target_asset", "cwe_id", "mitre_technique_id", "cvss_vector"):
            self.assertEqual(g[key], b[key])
        self.assertEqual((g["target_asset"], g["mitre_technique_id"], g["stride_category"]), ("merchant-portal", "T1190", "elevation_of_privilege"))

    def test_each_reference_serves_one_purpose(self):
        g, entries = c.for_grc(F, RUN, TAX, "2026-12-26T20:00:00.000000Z")
        self.assertFalse(set(g["verified_poc"]["evidence_refs"]) & {r for s in g["chain_steps"] for r in s["evidence_refs"]})
        self.assertEqual({e["kind"] for e in entries}, {"observation", "reproduction"})

    def test_success_text_shows_the_attack_and_not_normal_use(self):
        b = c.for_blue(F, RUN, TAX, [reply(BAD)], [reply(SAFE)], (F["exchanges"][1], reply(NORMAL)))
        poc = b["chain_steps"][0]["verified_poc"]
        self.assertIn(poc["success"]["body_contains"], BAD)
        self.assertNotIn(poc["success"]["body_contains"], NORMAL + SAFE)
        self.assertEqual(poc["request"]["query"], {"search": "%'OR '1'='1"})

    def test_unknown_machine_is_refused(self):
        f = copy.deepcopy(F)
        for e in f["exchanges"]:
            e["url"] = "http://elsewhere/x"
        with self.assertRaises(c.Unusable):
            c.for_grc(f, RUN, TAX, "2026-12-26T20:00:00.000000Z")


class Tags(unittest.TestCase):
    def test_only_a_real_id_is_used(self):
        try:
            import shipper
        except ImportError:
            self.skipTest("httpx is not installed here")
        header = lambda v: {"request_headers": [{"name": "x-exercise-run-id", "value": v}]}      # noqa: E731
        self.assertEqual(shipper.tag(header(RUN.upper())), RUN)
        self.assertIsNone(shipper.tag(header("x X-Exercise-Run-ID=" + RUN)))
        self.assertIsNone(shipper.tag({}))


if __name__ == "__main__":
    unittest.main()
