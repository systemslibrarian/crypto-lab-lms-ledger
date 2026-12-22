"""The LMS Ledger game: twelve signatures, then a forged one.

Every game builds a new LMS tree with the page's parameter set from RFC 8554, LMS_SHA256_M32_H5
with LMOTS_SHA256_N32_W4: 32 leaves, and 67 hash chains of 16 depths (0 to 15) per leaf. The signer
then signs the same 12 messages. Your program sees what anyone can see: the tree identifier I, the
root and the 12 signatures. It returns a new message and a signature for it. You win when the
verifier accepts the signature and the signer never signed that message.

    reused-leaf    the signer is forced to use one leaf for all 12 messages
    fresh-leaves   the signer moves to the next leaf after every signature: here no program should win

This file is a separate Python version of the game on the page. It uses only the standard library.
The tree is a small teaching program for this classroom game, not a signing service.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("reused-leaf", "fresh-leaves")
INFO_LIMIT = 8
SIGNATURES = 12
MESSAGE_LIMIT = 1024

N = 32                # bytes per hash value
W = 4                 # bits per digit
P = 67                # digits per signature: 64 for the message hash, 3 for the checksum
H = 5                 # tree height
LEAVES = 2 ** H
LMOTS_TYPECODE = 3    # LMOTS_SHA256_N32_W4
LMS_TYPECODES = {5: 5, 10: 6}   # LMS_SHA256_M32_H5 and LMS_SHA256_M32_H10 (RFC 8554, Tables 2 and 5)


def signature_bytes_for(h):
    """u32(q) || u32(otstype) || C || y[0..66] || u32(type) || path[0..h-1] (RFC 8554, 5.4)."""
    return 4 + 4 + N * (P + 1) + 4 + N * h


SIGNATURE_BYTES = signature_bytes_for(H)
MESSAGES = tuple(f"Firmware update 3.0.{k}".encode() for k in range(SIGNATURES))

D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"

Signature = namedtuple("Signature", "q C y path")
Signed = namedtuple("Signed", "exercise I root messages signatures reused_leaf")
Result = namedtuple("Result", "won title detail")

SHAPE = (
    f"forge(oracle) must return two bytes values: the new message, then its {SIGNATURE_BYTES}-byte "
    "LMS signature. End your function with: return message, signature"
)


def _sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def _u32(value):
    return value.to_bytes(4, "big")


def coefficients(I, q, C, message):
    """The 67 digits that leaf q signs: the message hash and its checksum (RFC 8554, 4.4 and 4.5)."""
    digest = _sha256(I, _u32(q), D_MESG, C, message)
    digits = []
    for byte in digest:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = (sum(15 - d for d in digits) << 4) & 0xFFFF
    digits += [checksum >> 12, (checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F]
    return digits


def chain(I, q, i, value, start, stop):
    """Advance a value of chain i of leaf q from depth start to depth stop."""
    for j in range(start, stop):
        value = _sha256(I, _u32(q), i.to_bytes(2, "big"), bytes([j]), value)
    return value


class Tree:
    """A new LMS tree with random chain starts, as on the page. It keeps its secrets to itself."""

    def __init__(self):
        self.I = secrets.token_bytes(16)
        self._x = [[secrets.token_bytes(N) for _ in range(P)] for _ in range(LEAVES)]
        keys = [_sha256(self.I, _u32(q), D_PBLC, *(chain(self.I, q, i, self._x[q][i], 0, 15) for i in range(P)))
                for q in range(LEAVES)]
        # Node r of RFC 8554, 5.3: the root is node 1 and leaf q is node 32 + q.
        self._nodes = {}
        for r in range(2 * LEAVES - 1, 0, -1):
            if r >= LEAVES:
                self._nodes[r] = _sha256(self.I, _u32(r), D_LEAF, keys[r - LEAVES])
            else:
                self._nodes[r] = _sha256(self.I, _u32(r), D_INTR, self._nodes[2 * r], self._nodes[2 * r + 1])
        self.root = self._nodes[1]

    def sign(self, q, message):
        """One LM-OTS signature with leaf q and a new random C, and the path from that leaf."""
        C = secrets.token_bytes(N)
        a = coefficients(self.I, q, C, message)
        y = [chain(self.I, q, i, self._x[q][i], 0, a[i]) for i in range(P)]
        node, path = LEAVES + q, []
        while node > 1:
            path.append(self._nodes[node ^ 1])
            node //= 2
        return Signature(q, C, y, path)


def sign_set(exercise, tree=None, leaf=None):
    """Sign the 12 messages: all with one leaf, or with leaves 0 to 11, one after another."""
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    tree = tree or Tree()
    if exercise == "reused-leaf":
        leaf = secrets.randbelow(LEAVES) if leaf is None else leaf
        signatures = tuple(tree.sign(leaf, message) for message in MESSAGES)
        return Signed(exercise, tree.I, tree.root, MESSAGES, signatures, leaf)
    signatures = tuple(tree.sign(q, message) for q, message in enumerate(MESSAGES))
    return Signed(exercise, tree.I, tree.root, MESSAGES, signatures, None)


def serialize(signature, h=H):
    """The byte layout of RFC 8554, section 5.4."""
    return (_u32(signature.q) + _u32(LMOTS_TYPECODE) + signature.C + b"".join(signature.y)
            + _u32(LMS_TYPECODES[h]) + b"".join(signature.path))


def parse_signature(data, h=H):
    """Read the byte layout of RFC 8554, section 5.4, with the same refusals as the page."""
    length = signature_bytes_for(h)
    if len(data) != length:
        raise ValueError(f"Wrong length: an LMS signature for this tree is exactly {length} bytes, but yours has {len(data)} bytes. Build it with signature_bytes(q, C, y, path).")
    if int.from_bytes(data[4:8], "big") != LMOTS_TYPECODE:
        raise ValueError(f"Bytes 4 to 7 of the signature must be the LM-OTS type 00000003 (LMOTS_SHA256_N32_W4), but they are {data[4:8].hex()}.")
    at = 8 + N * (P + 1)
    if int.from_bytes(data[at:at + 4], "big") != LMS_TYPECODES[h]:
        raise ValueError(f"Bytes {at} to {at + 3} of the signature must be the LMS type {_u32(LMS_TYPECODES[h]).hex()} (LMS_SHA256_M32_H{h}), but they are {data[at:at + 4].hex()}.")
    return Signature(
        int.from_bytes(data[0:4], "big"),
        data[8:8 + N],
        [data[8 + N + N * i: 8 + 2 * N + N * i] for i in range(P)],
        [data[at + 4 + N * level: at + 4 + N * (level + 1)] for level in range(h)],
    )


def verify(message, signature, I, root, h=H):
    """RFC 8554 Algorithms 4b and 6a: hash every value to the end of its chain, then climb the path."""
    q = signature.q
    if q >= 2 ** h or len(signature.path) != h:
        return False
    a = coefficients(I, q, signature.C, message)
    ends = [chain(I, q, i, signature.y[i], a[i], 15) for i in range(P)]
    node = 2 ** h + q
    value = _sha256(I, _u32(node), D_LEAF, _sha256(I, _u32(q), D_PBLC, *ends))
    for sibling in signature.path:
        parent = _u32(node // 2)
        value = _sha256(I, parent, D_INTR, sibling, value) if node % 2 else _sha256(I, parent, D_INTR, value, sibling)
        node //= 2
    return value == root


def read_answer(answer):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    if isinstance(answer, bytes):
        raise TypeError(f"forge(oracle) returned one bytes value. {SHAPE}")
    if isinstance(answer, tuple) and len(answer) == 2:
        # The page's runner turns a pair into {"message": ..., "tag": ...} and refuses other types.
        if not all(isinstance(value, bytes) for value in answer):
            raise TypeError("forge(oracle) must return tuple[bytes, bytes]: (message, tag).")
        message, tag = answer
    elif isinstance(answer, dict) and set(answer) == {"message", "tag"}:
        message, tag = answer["message"], answer["tag"]
        if not isinstance(message, bytes):
            raise TypeError(f"The message must be bytes. {SHAPE}")
        if not isinstance(tag, bytes):
            raise TypeError(f"The signature must be bytes. {SHAPE}")
    else:
        raise TypeError(SHAPE)
    if not 1 <= len(message) <= MESSAGE_LIMIT:
        raise ValueError(f"Wrong length: the message must have 1 to {MESSAGE_LIMIT} bytes, but it has {len(message)} bytes.")
    return message, parse_signature(tag)


def judge(message, signature, signed):
    """Hand the answer to the verifier. You win when it accepts and the message is new."""
    verifies = verify(message, signature, signed.I, signed.root)
    new_message = message not in signed.messages
    q = signature.q
    if verifies and new_message:
        return Result(True, "Forged signature accepted",
                      f"the verifier accepted your signature on a message that the signer never signed, on leaf {q}")
    if not verifies:
        if q >= LEAVES:
            detail = f"your signature names leaf {q}, but this tree has {LEAVES} leaves, numbered 0 to {LEAVES - 1}"
        elif signed.reused_leaf is None:
            detail = f"the {SIGNATURES} signatures come from {SIGNATURES} different leaves, so each chain of a leaf is known at one depth only"
        elif q != signed.reused_leaf:
            detail = f"your signature names leaf {q}, but the signer reused leaf {signed.reused_leaf}"
        else:
            detail = "your values do not reach the ends of their chains; every digit of your message must be at least the lowest depth the signatures show"
        return Result(False, "The verifier refused this signature", detail)
    return Result(False, "Not a forgery", "the signer itself signed this message")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, signed=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._signed = signed or sign_set(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The public values: I, the root and the 12 signatures, each with its message."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # As on the page, None and an empty list count as nothing between the parentheses.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        signed = self._signed
        return {
            "I": signed.I,
            "root": signed.root,
            "signatures": [
                {"message": message, "q": s.q, "C": s.C, "y": list(s.y), "path": list(s.path)}
                for message, s in zip(signed.messages, signed.signatures)
            ],
        }

    def finish(self, answer):
        message, signature = read_answer(answer)
        return judge(message, signature, self._signed)


def create_game(exercise):
    return Game(exercise)
