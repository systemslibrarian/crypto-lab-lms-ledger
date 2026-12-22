import hashlib
import math

# The page's parameter set from RFC 8554: LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4.
P = 67                                  # digits per signature: 64 from the message hash, 3 checksum digits
LMOTS_TYPE = bytes.fromhex("00000003")  # LMOTS_SHA256_N32_W4: every digit is a number from 0 to 15
LMS_TYPE = bytes.fromhex("00000005")    # LMS_SHA256_M32_H5: 32 leaves, so a path has 5 values

MESSAGE = b"Firmware update 9.9 (never signed)"
MAX_CANDIDATES = 5000                   # one candidate is one randomizer C for MESSAGE


def digits(I, q, C, message):
    """The 67 digits that leaf q signs for this message and randomizer C (RFC 8554, 4.4 and 4.5)."""
    Q = hashlib.sha256(I + q.to_bytes(4, "big") + b"\x81\x81" + C + message).digest()
    a = []
    for byte in Q:
        a += [byte >> 4, byte & 15]
    checksum = sum(15 - d for d in a) << 4
    a += [checksum >> 12, (checksum >> 8) & 15, (checksum >> 4) & 15]
    return a


def chain(I, q, i, value, start, stop):
    """Hash a value of chain i of leaf q forward, from depth start to depth stop (RFC 8554, 4.5)."""
    for j in range(start, stop):
        value = hashlib.sha256(I + q.to_bytes(4, "big") + i.to_bytes(2, "big") + bytes([j]) + value).digest()
    return value


def signature_bytes(q, C, y, path):
    """An LMS signature in the byte layout of RFC 8554, section 5.4: 2,348 bytes."""
    return q.to_bytes(4, "big") + LMOTS_TYPE + C + b"".join(y) + LMS_TYPE + b"".join(path)


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    I = info["I"]
    signed = info["signatures"]

    # 1. Use the leaf that signed most often, and only its signatures.
    leaves = [s["q"] for s in signed]
    q = max(set(leaves), key=leaves.count)
    same_leaf = [s for s in signed if s["q"] == q]
    give_up = (MESSAGE, signature_bytes(q, same_leaf[0]["C"], same_leaf[0]["y"], same_leaf[0]["path"]))
    if len(same_leaf) < 2:
        # With one signature, a higher message digit always means a lower checksum digit.
        print("Every leaf signed only once, so no candidate can pass.")
        return give_up

    # 2. Chain i is known at the depth of every digit i that a signature signed.
    #    Hashing goes forward only, so the lowest of these depths, the floor, is what counts.
    known = [(digits(I, q, s["C"], s["message"]), s["y"]) for s in same_leaf]
    floor = [min(a[i] for a, _ in known) for i in range(P)]
    low = [next(y[i] for a, y in known if a[i] == floor[i]) for i in range(P)]

    # 3. Try randomizers C until every digit t[i] of MESSAGE is at least floor[i].
    #    A message digit passes with chance (16 - floor[i]) / 16. For the 3 checksum digits
    #    this is only a rough guess, so the product is an estimate of the cost, not exact.
    expected = 1 / math.prod((16 - f) / 16 for f in floor)
    for tries in range(1, MAX_CANDIDATES + 1):
        C = tries.to_bytes(32, "big")
        t = digits(I, q, C, MESSAGE)
        if all(t[i] >= floor[i] for i in range(P)):
            break
    else:
        print(f"No candidate passed in {MAX_CANDIDATES} tries. The floors predict about {expected:.3g}.")
        return give_up
    print(f"{len(same_leaf)} signatures on leaf {q}. The floors predict about {expected:.3g} candidates; this game needed {tries}.")

    # 4. Hash each known value forward from its floor to the new digit. The path stays the same.
    y = [chain(I, q, i, low[i], floor[i], t[i]) for i in range(P)]
    return MESSAGE, signature_bytes(q, C, y, same_leaf[0]["path"])
