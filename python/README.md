# LMS Ledger Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-lms-ledger/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/reused_leaf.py` and read it. It already has `digits(I, q, C, message)`, the 67
   digits that a leaf signs, `chain(I, q, i, value, start, stop)`, which hashes a value of a chain
   forward, and `signature_bytes(q, C, y, path)`, which writes a signature in the byte layout of
   RFC 8554.
2. Run it. It sends the first signature, which is valid only for the first message, together with
   a new message. So the verifier refuses it, and it wins no games yet.

   ```sh
   python3 run_game.py starters/reused_leaf.py
   ```

3. Change the program until it wins.
4. Then run the same program against a signer that never uses a leaf twice:

   ```sh
   python3 run_game.py starters/reused_leaf.py --exercise fresh-leaves
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | Who signed the 12 messages | What your program returns |
| --- | --- | --- |
| `reused-leaf` | a broken signer that used one leaf for all 12 messages | a new message and its signature |
| `fresh-leaves` | a signer that moves to the next leaf after every signature | the same, but here no program should win |

Every game builds a new tree with the page's parameter set, LMS-SHA256-M32-H5 with
LMOTS-SHA256-N32-W4: 32 leaves, and 67 hash chains of depths 0 to 15 for every leaf.
`oracle.info()` returns a dictionary with `I` (16 bytes), `root` (32 bytes) and `signatures`, a list
of 12 dictionaries. Each has `message`, `q` (the leaf number), `C` (32 bytes), `y` (a list of 67
values of 32 bytes) and `path` (a list of 5 values of 32 bytes). You may call `oracle.info()` up to
8 times per game, and you return one answer: `return message, signature`.

You win a game when two things are true:

- the verifier accepts your signature on your message under the root of that game, and
- your message is not one of the 12 messages that the signer signed.

The message has 1 to 1,024 bytes. The signature has exactly 2,348 bytes: `q` (4 bytes), the LM-OTS
type `00000003`, `C`, the 67 values `y`, the LMS type `00000005` and the 5 values of `path`. A wrong
length or a wrong typecode stops the game as an error, never as a loss or a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What to measure

A signature shows chain i at the depth of digit i, and a hash can be computed forward only. Count
how many randomizers C your program tries in each game, and compare that with your estimate before
you run. Then let your program use only 2 of the 12 signatures and measure again.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two signers, the verifier and the rules of the game, in the standard library.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions that the page also has. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`. The fixture holds the top-level signature of RFC 8554
  Appendix F, Test Case 2, which uses the same LM-OTS parameter set.

The tree here is a small teaching program for this classroom game. Real software should use a
maintained and reviewed library, and a signer must never use a leaf twice.
