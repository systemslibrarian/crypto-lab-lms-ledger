import hashlib

# The page's parameter set from RFC 8554: LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4.
P = 67                                  # digits per signature: 64 from the message hash, 3 checksum digits
LMOTS_TYPE = bytes.fromhex("00000003")  # LMOTS_SHA256_N32_W4: every digit is a number from 0 to 15
LMS_TYPE = bytes.fromhex("00000005")    # LMS_SHA256_M32_H5: 32 leaves, so a path has 5 values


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
    first = signed[0]
    print(len(signed), "signatures, on these leaves:", [s["q"] for s in signed])
    print("digits of the first signature:", digits(I, first["q"], first["C"], first["message"]))

    message = b"Firmware update 9.9 (never signed)"

    # TODO: A signature shows chain i of its leaf at the depth of digit i, its value y[i].
    # You can hash a value forward, never back, and you may choose the randomizer C yourself.
    # Use what the signatures show to build a valid signature for your message.
    # For now this sends the first signature with a new message, so the verifier refuses it.
    return message, signature_bytes(first["q"], first["C"], first["y"], first["path"])
