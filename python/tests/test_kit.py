"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "leaf-reuse.json").read_text(encoding="utf-8"))
REUSED = FIXTURE["reused_leaf"]
FRESH = FIXTURE["fresh_leaves"]
TC2 = FIXTURE["rfc8554_test_case_2"]
SOLUTION = (ROOT / "solutions" / "reused_leaf.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "reused_leaf.py").read_text(encoding="utf-8")
KEY_LINE = 'same_leaf = [s for s in signed if s["q"] == q]'
# The control: only 2 of the 12 signatures, so the floors stay high and the checksum blocks every candidate.
CONTROL = SOLUTION.replace(KEY_LINE, KEY_LINE + "[:2]")
SHAPE = ("forge(oracle) must return two bytes values: the new message, then its 2348-byte LMS signature. "
         "End your function with: return message, signature")


def fixture_set(which):
    source = REUSED if which == "reused-leaf" else FRESH
    return oracle.Signed(
        which,
        bytes.fromhex(source["I"]),
        bytes.fromhex(source["root"]),
        tuple(message.encode() for message in source["messages"]),
        tuple(oracle.parse_signature(bytes.fromhex(hex_text)) for hex_text in source["signatures"]),
        REUSED["q"] if which == "reused-leaf" else None,
    )


def forged_with(change):
    data = bytearray.fromhex(REUSED["forged_signature"])
    change(data)
    return bytes(data)


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")

    def start():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["forge"]

    return start


def play(source, exercise, games, quiet=True):
    """Play fresh games with run_game's own rules and return the results."""
    start = load(source)
    results = []
    for _ in range(games):
        program = start()
        if quiet:
            program.__globals__["print"] = lambda *args, **kwargs: None
        results.append(run_game.play(program, exercise))
    return results


class FixtureTests(unittest.TestCase):
    def test_the_fixture_and_rfc_8554_test_case_2_are_reproduced(self):
        signed = fixture_set("reused-leaf")
        for k, signature in enumerate(signed.signatures):
            self.assertEqual(oracle.serialize(signature).hex(), REUSED["signatures"][k])
            self.assertEqual(signature.q, REUSED["q"])
            self.assertTrue(oracle.verify(signed.messages[k], signature, signed.I, signed.root))
        digits = [oracle.coefficients(signed.I, REUSED["q"], s.C, m) for s, m in zip(signed.signatures, signed.messages)]
        self.assertEqual(digits[0], REUSED["digits_0"])
        self.assertEqual([min(d[i] for d in digits) for i in range(oracle.P)], REUSED["floor"])
        self.assertEqual([min(digits[0][i], digits[1][i]) for i in range(oracle.P)], REUSED["floor_of_first_two"])
        forged = oracle.parse_signature(bytes.fromhex(REUSED["forged_signature"]))
        message = REUSED["forged_message"].encode()
        self.assertEqual(oracle.coefficients(signed.I, REUSED["q"], forged.C, message), REUSED["forged_digits"])
        self.assertTrue(oracle.verify(message, forged, signed.I, signed.root))
        self.assertFalse(oracle.verify(message + b"!", forged, signed.I, signed.root))
        self.assertEqual((oracle.LMS_TYPECODES[5].to_bytes(4, "big") + oracle.LMOTS_TYPECODE.to_bytes(4, "big")
                          + signed.I + signed.root).hex(), REUSED["public_key"])

        honest = fixture_set("fresh-leaves")
        self.assertEqual([s.q for s in honest.signatures], list(range(oracle.SIGNATURES)))
        self.assertTrue(all(oracle.verify(m, s, honest.I, honest.root) for m, s in zip(honest.messages, honest.signatures)))

        published = oracle.parse_signature(bytes.fromhex(TC2["signature"]), TC2["h"])
        self.assertEqual(oracle.serialize(published, TC2["h"]).hex(), TC2["signature"])
        self.assertTrue(oracle.verify(bytes.fromhex(TC2["message"]), published, bytes.fromhex(TC2["I"]), bytes.fromhex(TC2["root"]), TC2["h"]))
        changed = bytearray.fromhex(TC2["message"])
        changed[-1] ^= 1
        self.assertFalse(oracle.verify(bytes(changed), published, bytes.fromhex(TC2["I"]), bytes.fromhex(TC2["root"]), TC2["h"]))

    def test_the_constants_match_the_page(self):
        parameters = FIXTURE["parameters"]
        self.assertEqual((oracle.INFO_LIMIT, oracle.SIGNATURES, oracle.MESSAGE_LIMIT), (8, 12, 1024))
        self.assertEqual(oracle.SIGNATURE_BYTES, parameters["signature_bytes"])
        self.assertEqual(oracle.LEAVES, parameters["leaves"])
        self.assertEqual([m.decode() for m in oracle.MESSAGES], REUSED["messages"])

    def test_a_win_needs_a_verifying_signature_and_a_new_message(self):
        signed = fixture_set("reused-leaf")
        message = REUSED["forged_message"].encode()
        forged = bytes.fromhex(REUSED["forged_signature"])

        def result(answer_message, answer_signature, which=signed):
            return oracle.judge(answer_message, oracle.parse_signature(answer_signature), which)

        won = result(message, forged)
        self.assertEqual((won.won, won.title), (True, "Forged signature accepted"))
        genuine = result(signed.messages[3], bytes.fromhex(REUSED["signatures"][3]))
        self.assertEqual((genuine.won, genuine.title), (False, "Not a forgery"))
        for answer in ((message + b"!", forged), (signed.messages[0], forged), (signed.messages[0] + b" ", bytes.fromhex(REUSED["signatures"][0]))):
            lost = result(*answer)
            self.assertEqual((lost.won, lost.title), (False, "The verifier refused this signature"))
        self.assertIn("this tree has 32 leaves", result(message, forged_with(lambda b: b.__setitem__(3, 32))).detail)
        self.assertIn("the signer reused leaf 5", result(message, forged_with(lambda b: b.__setitem__(3, 4))).detail)
        self.assertIn("lowest depth", result(message + b"!", forged).detail)
        for at in (8, 40, 2188):
            self.assertFalse(result(message, forged_with(lambda b, at=at: b.__setitem__(at, b[at] ^ 1))).won)
        honest = result(message, bytes.fromhex(FRESH["signatures"][0]), fixture_set("fresh-leaves"))
        self.assertIn("12 different leaves", honest.detail)


class GameTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games(self):
        for outcome in play(SOLUTION, "reused-leaf", 5):
            self.assertEqual((outcome.won, outcome.title), (True, "Forged signature accepted"))

    def test_the_starter_and_the_control_lose(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        for source in (STARTER, CONTROL):
            for outcome in play(source, "reused-leaf", 3):
                self.assertEqual((outcome.won, outcome.title), (False, "The verifier refused this signature"))

    def test_the_same_program_loses_against_the_stateful_signer(self):
        for outcome in play(SOLUTION, "fresh-leaves", 3):
            self.assertEqual((outcome.won, outcome.title), (False, "The verifier refused this signature"))
            self.assertIn("12 different leaves", outcome.detail)

    def test_every_game_has_a_new_tree_a_new_leaf_and_new_randomizers(self):
        sets = [oracle.sign_set("reused-leaf") for _ in range(2)]
        self.assertNotEqual(sets[0].I, sets[1].I)
        self.assertNotEqual(sets[0].root, sets[1].root)
        for signed in sets:
            self.assertTrue(all(s.q == signed.reused_leaf for s in signed.signatures))
            self.assertEqual(len({s.C for s in signed.signatures}), oracle.SIGNATURES)
            self.assertTrue(oracle.verify(signed.messages[7], signed.signatures[7], signed.I, signed.root))
        leaves = {signed.reused_leaf for signed in sets}
        while len(leaves) < 2 and len(sets) < 8:
            sets.append(oracle.sign_set("reused-leaf"))
            leaves.add(sets[-1].reused_leaf)
        self.assertGreater(len(leaves), 1)
        honest = oracle.sign_set("fresh-leaves")
        self.assertEqual([s.q for s in honest.signatures], list(range(oracle.SIGNATURES)))
        self.assertIsNone(honest.reused_leaf)

    def test_info_discloses_only_public_values_and_keeps_its_limits(self):
        game = oracle.Game("reused-leaf", fixture_set("reused-leaf"))
        info = game.info()
        self.assertEqual(sorted(info), ["I", "root", "signatures"])
        self.assertEqual(len(info["signatures"]), oracle.SIGNATURES)
        first = info["signatures"][0]
        self.assertEqual(sorted(first), ["C", "message", "path", "q", "y"])
        self.assertEqual((len(first["y"]), len(first["path"])), (oracle.P, oracle.H))
        self.assertEqual(oracle.serialize(oracle.Signature(first["q"], first["C"], first["y"], first["path"])).hex(), REUSED["signatures"][0])
        self.assertEqual(game.info(None), game.info([]))
        oracle_view, errors = run_game.open_oracle(oracle.Game("reused-leaf", fixture_set("reused-leaf")))
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle_view.info("please")
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle_view.info()  # the first broken rule ends the game
        self.assertEqual(len(errors), 1)
        greedy = oracle.Game("reused-leaf", fixture_set("reused-leaf"))
        for _ in range(oracle.INFO_LIMIT):
            greedy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            greedy.info()
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info"])

    def test_wrong_answers_are_errors_in_the_page_order(self):
        message = REUSED["forged_message"].encode()
        forged = bytes.fromhex(REUSED["forged_signature"])
        cases = [
            (forged, f"forge(oracle) returned one bytes value. {SHAPE}"),
            (7, SHAPE), ("text", SHAPE), (None, SHAPE), ([message, forged], SHAPE), ((message, forged, b""), SHAPE),
            ({"message": message}, SHAPE), ({"message": message, "signature": forged}, SHAPE),
            ((message, "00"), "forge(oracle) must return tuple[bytes, bytes]: (message, tag)."),
            ({"message": "text", "tag": forged}, f"The message must be bytes. {SHAPE}"),
            ({"message": message, "tag": [1, 2]}, f"The signature must be bytes. {SHAPE}"),
            ((b"", forged), "Wrong length: the message must have 1 to 1024 bytes, but it has 0 bytes."),
            ((bytes(1025), forged), "Wrong length: the message must have 1 to 1024 bytes, but it has 1025 bytes."),
            ((message, bytes(2347)), "Wrong length: an LMS signature for this tree is exactly 2348 bytes, but yours has 2347 bytes. Build it with signature_bytes(q, C, y, path)."),
            ((message, forged_with(lambda b: b.__setitem__(7, 4))),
             "Bytes 4 to 7 of the signature must be the LM-OTS type 00000003 (LMOTS_SHA256_N32_W4), but they are 00000004."),
            ((message, forged_with(lambda b: b.__setitem__(2187, 6))),
             "Bytes 2184 to 2187 of the signature must be the LMS type 00000005 (LMS_SHA256_M32_H5), but they are 00000006."),
        ]
        for answer, says in cases:
            with self.assertRaises((TypeError, ValueError)) as caught:
                oracle.read_answer(answer)
            self.assertEqual(str(caught.exception), says)
        self.assertEqual(len(oracle.read_answer((bytes(1024), forged))[0]), 1024)
        self.assertEqual(oracle.read_answer({"message": message, "tag": forged})[1].q, REUSED["q"])

    def test_run_game_works_as_a_command(self):
        def run(*arguments):
            return subprocess.run([sys.executable, "-B", "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        won = run("solutions/reused_leaf.py", "--trials", "2")
        self.assertEqual(won.returncode, 0, won.stderr)
        self.assertIn("reused-leaf: 2/2 wins", won.stdout)
        lost = run("starters/reused_leaf.py", "--trials", "2")
        self.assertIn("reused-leaf: 0/2 wins", lost.stdout)
        fixed = run("solutions/reused_leaf.py", "--exercise", "fresh-leaves", "--trials", "2")
        self.assertIn("fresh-leaves: 0/2 wins", fixed.stdout)


if __name__ == "__main__":
    unittest.main()
