/**
 * The Challenge game of src/challenge/leaf-reuse.ts: every win condition, every refusal and every
 * explanation, judged with the lab's own lmsVerify.
 */

import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { H, P, W, chain, lmotsCoefficients, lmsVerify, toHex, type LmsSignature } from '../src/lms.ts';
import {
  INFO_LIMIT,
  LEAVES,
  LMOTS_TYPECODE,
  LMS_TYPECODE,
  MESSAGES,
  MESSAGE_LIMIT,
  SIGNATURES,
  SIGNATURE_BYTES,
  createLeafReuseChallenge,
  evaluateForgery,
  explainForgery,
  parseSignature,
  publicValues,
  readForgery,
  serializeSignature,
  signSet,
  type Forgery,
  type SignedSet,
} from '../src/challenge/leaf-reuse.ts';

/**
 * Values made by a standalone script written from RFC 8554, whose verifier first accepted the
 * published top-level signature of RFC 8554 Appendix F, Test Case 2 (H10, W4).
 */
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/leaf-reuse.json', import.meta.url), 'utf8'),
) as {
  parameters: { lms_type: string; lmots_type: string; signature_bytes: number; leaves: number; p: number };
  reused_leaf: {
    I: string; root: string; public_key: string; q: number; messages: string[]; signatures: string[];
    digits_0: number[]; floor: number[]; floor_of_first_two: number[];
    forged_message: string; forged_signature: string; forged_digits: number[]; candidates_tried: number;
  };
  fresh_leaves: { I: string; root: string; messages: string[]; signatures: string[] };
  rfc8554_test_case_2: { h: number; I: string; root: string; message: string; signature: string };
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const REUSED = fixture.reused_leaf;

/** The fixture's signatures as one game's set. */
function fixtureSet(which: 'reused-leaf' | 'fresh-leaves'): SignedSet {
  const source = which === 'reused-leaf' ? REUSED : fixture.fresh_leaves;
  return {
    signer: which,
    id: bytes(source.I),
    root: bytes(source.root),
    messages: source.messages.map(text),
    signatures: source.signatures.map((hex) => parseSignature(bytes(hex))),
    reusedLeaf: which === 'reused-leaf' ? REUSED.q : null,
  };
}

type Info = {
  I: Uint8Array;
  root: Uint8Array;
  signatures: { message: Uint8Array; q: number; C: Uint8Array; y: Uint8Array[]; path: Uint8Array[] }[];
};
const info = async (game: StudentGame<Forgery>): Promise<Info> => await game.oracles.info(null) as unknown as Info;

/** The page's runner hands a returned (message, signature) pair over as { message, tag }. */
const asSent = (message: Uint8Array, tag: Uint8Array): unknown => ({ message, tag });

const TARGET = text('Firmware update 9.9 (never signed)');

/**
 * The worked attack, written with the lab's own LM-OTS code: keep the leaf used most often, take
 * the lowest depth per chain over the first `use` of its signatures, try randomizers until every
 * digit reaches its floor, and hash the known values forward. With use = 2 it is the control.
 */
async function attack(given: Info, use = SIGNATURES, maxTries = 5000): Promise<{ message: Uint8Array; tag: Uint8Array }> {
  const leaves = given.signatures.map((s) => s.q);
  const q = leaves.reduce((best, leaf) => (leaves.filter((x) => x === leaf).length > leaves.filter((x) => x === best).length ? leaf : best));
  const same = given.signatures.filter((s) => s.q === q).slice(0, use);
  const giveUp = { message: TARGET, tag: serializeSignature({ leafIndex: q, C: same[0].C, otsSignature: same[0].y, authPath: same[0].path }) };
  if (same.length < 2) return giveUp;
  const known = await Promise.all(same.map((s) => lmotsCoefficients(given.I, q, s.C, s.message, W)));
  const floor = Array.from({ length: P }, (_, i) => Math.min(...known.map((a) => a[i])));
  const low = floor.map((depth, i) => same[known.findIndex((a) => a[i] === depth)].y[i]);
  for (let tries = 1; tries <= maxTries; tries += 1) {
    const C = new Uint8Array(32);
    new DataView(C.buffer).setUint32(28, tries);
    const t = await lmotsCoefficients(given.I, q, C, TARGET, W);
    if (t.every((digit, i) => digit >= floor[i])) {
      const y = await Promise.all(low.map((value, i) => chain(given.I, q, i, value, floor[i], t[i])));
      return { message: TARGET, tag: serializeSignature({ leafIndex: q, C, otsSignature: y, authPath: same[0].path }) };
    }
  }
  return giveUp;
}

/** The fixture's forged signature with one field changed. */
function forgedWith(change: (bytes: Uint8Array) => void): Uint8Array {
  const copy = bytes(REUSED.forged_signature);
  change(copy);
  return copy;
}

// Building a tree takes 32,160 SHA-256 calls through Web Crypto, slow on a busy machine.
describe('Leaf reuse forgery Challenge', { timeout: 120_000 }, () => {
  it('pins the constants and exactly the public values that info() discloses', async () => {
    expect(INFO_LIMIT).toBe(8);
    expect(SIGNATURES).toBe(12);
    expect(MESSAGE_LIMIT).toBe(1024);
    expect(LEAVES).toBe(fixture.parameters.leaves);
    expect(SIGNATURE_BYTES).toBe(fixture.parameters.signature_bytes);
    expect(toHex(Uint8Array.of(0, 0, 0, LMS_TYPECODE))).toBe(fixture.parameters.lms_type);
    expect(toHex(Uint8Array.of(0, 0, 0, LMOTS_TYPECODE))).toBe(fixture.parameters.lmots_type);
    expect(P).toBe(fixture.parameters.p);
    expect(MESSAGES).toEqual(REUSED.messages);
    expect(MESSAGES).toEqual(fixture.fresh_leaves.messages);
    expect(toHex(Uint8Array.of(0, 0, 0, LMS_TYPECODE, 0, 0, 0, LMOTS_TYPECODE)) + REUSED.I + REUSED.root).toBe(REUSED.public_key);

    const game = await createLeafReuseChallenge('reused-leaf', { set: fixtureSet('reused-leaf') });
    const given = await info(game);
    expect(Object.keys(given).sort()).toEqual(['I', 'root', 'signatures']);
    expect(toHex(given.I)).toBe(REUSED.I);
    expect(toHex(given.root)).toBe(REUSED.root);
    expect(given.signatures).toHaveLength(SIGNATURES);
    given.signatures.forEach((s, k) => {
      expect(Object.keys(s).sort()).toEqual(['C', 'message', 'path', 'q', 'y']);
      expect(new TextDecoder().decode(s.message)).toBe(REUSED.messages[k]);
      expect(s.q).toBe(REUSED.q);
      expect(s.y).toHaveLength(P);
      expect(s.path).toHaveLength(H);
      expect(toHex(serializeSignature({ leafIndex: s.q, C: s.C, otsSignature: s.y, authPath: s.path }))).toBe(REUSED.signatures[k]);
    });
    // The values are copies: changing them does not change the game.
    given.I[0] ^= 1;
    given.signatures[0].y[0][0] ^= 1;
    const again = await info(game);
    expect(toHex(again.I)).toBe(REUSED.I);
    expect(toHex(serializeSignature({ leafIndex: again.signatures[0].q, C: again.signatures[0].C, otsSignature: again.signatures[0].y, authPath: again.signatures[0].path }))).toBe(REUSED.signatures[0]);
    expect(publicValues(fixtureSet('fresh-leaves'))).toMatchObject({ root: bytes(fixture.fresh_leaves.root) });
  });

  it('reproduces the fixture and RFC 8554 Test Case 2 with the lab’s own verifier', async () => {
    const set = fixtureSet('reused-leaf');
    const I = set.id;
    for (const [k, signature] of set.signatures.entries()) {
      expect(toHex(serializeSignature(signature))).toBe(REUSED.signatures[k]);
      expect(await lmsVerify(set.messages[k], signature, I, set.root, W, H)).toBe(true);
    }
    const digits = await Promise.all(set.signatures.map((s, k) => lmotsCoefficients(I, REUSED.q, s.C, set.messages[k], W)));
    expect(digits[0]).toEqual(REUSED.digits_0);
    expect(Array.from({ length: P }, (_, i) => Math.min(...digits.map((a) => a[i])))).toEqual(REUSED.floor);
    expect(Array.from({ length: P }, (_, i) => Math.min(digits[0][i], digits[1][i]))).toEqual(REUSED.floor_of_first_two);

    const forged = parseSignature(bytes(REUSED.forged_signature));
    expect(await lmotsCoefficients(I, REUSED.q, forged.C, text(REUSED.forged_message), W)).toEqual(REUSED.forged_digits);
    expect(REUSED.forged_digits.every((digit, i) => digit >= REUSED.floor[i])).toBe(true);
    expect(REUSED.candidates_tried).toBe(5);
    const result = await evaluateForgery({ message: text(REUSED.forged_message), signature: forged }, set);
    expect(result).toEqual({ verifies: true, newMessage: true, won: true });

    const honest = fixtureSet('fresh-leaves');
    expect(honest.signatures.map((s) => s.leafIndex)).toEqual(Array.from({ length: SIGNATURES }, (_, k) => k));
    for (const [k, signature] of honest.signatures.entries()) {
      expect(await lmsVerify(honest.messages[k], signature, honest.id, honest.root, W, H)).toBe(true);
    }

    // RFC 8554 Appendix F, Test Case 2: the top level is LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4.
    const tc2 = fixture.rfc8554_test_case_2;
    const published = parseSignature(bytes(tc2.signature), tc2.h);
    expect(toHex(serializeSignature(published, tc2.h))).toBe(tc2.signature);
    expect(await lmsVerify(bytes(tc2.message), published, bytes(tc2.I), bytes(tc2.root), W, tc2.h)).toBe(true);
    const changed = bytes(tc2.message);
    changed[changed.length - 1] ^= 1;
    expect(await lmsVerify(changed, published, bytes(tc2.I), bytes(tc2.root), W, tc2.h)).toBe(false);
  });

  it('is won by the worked attack in a fresh game, and never by the control or against fresh leaves', async () => {
    const game = await createLeafReuseChallenge('reused-leaf');
    const answer = await attack(await info(game));
    const outcome = await game.finish(game.parseResult(asSent(answer.message, answer.tag)));
    expect(outcome).toMatchObject({ won: true, title: 'Forged signature accepted' });
    expect(outcome.detail).toContain(`the path from leaf ${answer.tag[3]} led to the public root`);

    // The control keeps 2 of the 12 signatures. A candidate then passes with a chance near 10⁻¹¹.
    const control = await createLeafReuseChallenge('reused-leaf', { set: fixtureSet('reused-leaf') });
    const two = await attack(await info(control), 2, 500);
    const lost = await control.finish(control.parseResult(asSent(two.message, two.tag)));
    expect(lost).toMatchObject({ won: false, title: 'The verifier refused this signature' });
    expect(lost.detail).toContain('does not match leaf 5');

    const fresh = await createLeafReuseChallenge('fresh-leaves', { set: fixtureSet('fresh-leaves') });
    const given = await info(fresh);
    expect(given.signatures.map((s) => s.q)).toEqual(Array.from({ length: SIGNATURES }, (_, k) => k));
    const honest = await attack(given);
    const refused = await fresh.finish(fresh.parseResult(asSent(honest.message, honest.tag)));
    expect(refused).toMatchObject({ won: false, title: 'The verifier refused this signature' });
    expect(refused.detail).toContain('come from 12 different leaves');
  });

  it('makes a new tree, a new leaf and new randomizers for every game', async () => {
    const sets = [await signSet('reused-leaf'), await signSet('reused-leaf')];
    expect(new Set(sets.map((set) => toHex(set.id))).size).toBe(2);
    expect(new Set(sets.map((set) => toHex(set.root))).size).toBe(2);
    for (const set of sets) {
      expect(set.signatures.every((s) => s.leafIndex === set.reusedLeaf)).toBe(true);
      expect(new Set(set.signatures.map((s) => toHex(s.C))).size).toBe(SIGNATURES);
      expect(await lmsVerify(set.messages[11], set.signatures[11], set.id, set.root, W, H)).toBe(true);
    }
    // The reused leaf is drawn again in every game: 8 games on one leaf would have chance 32⁻⁷.
    const leaves = new Set(sets.map((set) => set.reusedLeaf));
    for (let extra = 0; extra < 6 && leaves.size < 2; extra += 1) leaves.add((await signSet('reused-leaf')).reusedLeaf);
    expect(leaves.size).toBeGreaterThan(1);

    const honest = await signSet('fresh-leaves');
    expect(honest.reusedLeaf).toBeNull();
    expect(honest.signatures.map((s) => s.leafIndex)).toEqual(Array.from({ length: SIGNATURES }, (_, k) => k));
    expect(await lmsVerify(honest.messages[3], honest.signatures[3], honest.id, honest.root, W, H)).toBe(true);

    // A forgery made in one game fails in the next game, which has another root.
    const forged = await evaluateForgery(
      { message: text(REUSED.forged_message), signature: parseSignature(bytes(REUSED.forged_signature)) }, sets[0],
    );
    expect(forged).toEqual({ verifies: false, newMessage: true, won: false });
  });

  it('needs a signature that the verifier accepts and a new message, each on its own', async () => {
    const set = fixtureSet('reused-leaf');
    const conditions = async (message: Uint8Array, signature: Uint8Array): Promise<unknown> =>
      evaluateForgery({ message, signature: parseSignature(signature) }, set);
    const forged = bytes(REUSED.forged_signature);
    expect(await conditions(text(REUSED.forged_message), forged)).toEqual({ verifies: true, newMessage: true, won: true });
    expect(await conditions(text(REUSED.messages[3]), bytes(REUSED.signatures[3]))).toEqual({ verifies: true, newMessage: false, won: false });
    expect(await conditions(text(`${REUSED.forged_message}!`), forged)).toEqual({ verifies: false, newMessage: true, won: false });
    expect(await conditions(text(REUSED.messages[0]), forged)).toEqual({ verifies: false, newMessage: false, won: false });
    // A signed message with one more byte is a new message, and so is one of the same length.
    expect(await conditions(text('Firmware update 3.1.0'), bytes(REUSED.signatures[0]))).toEqual({ verifies: false, newMessage: true, won: false });
    expect(await conditions(text(`${REUSED.messages[0]} `), bytes(REUSED.signatures[0]))).toEqual({ verifies: false, newMessage: true, won: false });
    // One changed value, one changed path node or one changed randomizer is refused.
    for (const at of [8, 40, 2188]) {
      expect(await conditions(text(REUSED.forged_message), forgedWith((b) => { b[at] ^= 1; }))).toMatchObject({ verifies: false, won: false });
    }
  });

  it('explains every result in plain words', async () => {
    const set = fixtureSet('reused-leaf');
    const explain = async (message: Uint8Array, signature: Uint8Array, which = set): Promise<{ title: string; detail: string }> => {
      const answer = { message, signature: parseSignature(signature) };
      return explainForgery(await evaluateForgery(answer, which), which, answer);
    };
    expect(await explain(text(REUSED.forged_message), bytes(REUSED.forged_signature))).toEqual({
      title: 'Forged signature accepted',
      detail: 'The lab’s verifier accepted your signature on a message that the signer never signed. It hashed each of your 67 values to the end of its chain, and the path from leaf 5 led to the public root.',
    });
    expect(await explain(text(REUSED.messages[2]), bytes(REUSED.signatures[2]))).toEqual({
      title: 'Not a forgery',
      detail: 'The signer itself signed this message, so its signature proves nothing new. Return a message that is not one of the 12 signed messages.',
    });
    const refused = 'The verifier refused this signature';
    expect(await explain(text(REUSED.forged_message), forgedWith((b) => { b[3] = 32; }))).toEqual({
      title: refused,
      detail: 'Your signature names leaf 32, but this tree has 32 leaves, numbered 0 to 31. The first 4 bytes of a signature are the leaf number q.',
    });
    expect(await explain(text(REUSED.forged_message), forgedWith((b) => { b[3] = 4; }))).toEqual({
      title: refused,
      detail: 'Your signature names leaf 4, but the signer reused leaf 5. Only the chains of leaf 5 are known at low depths.',
    });
    expect(await explain(text(`${REUSED.forged_message}!`), bytes(REUSED.forged_signature))).toEqual({
      title: refused,
      detail: 'The verifier hashed each of your values to the end of its chain, and the result does not match leaf 5. Each of the 67 digits of your message, the 3 checksum digits too, must be at least the lowest depth that the signatures show for that chain. Then hash each value forward from that depth to your digit.',
    });
    // A signed message with a signature that does not verify: the refusal comes first.
    expect(await explain(text(REUSED.messages[0]), bytes(REUSED.forged_signature))).toMatchObject({ title: refused, detail: expect.stringContaining('does not match leaf 5') });
    expect(await explain(text(REUSED.forged_message), bytes(fixture.fresh_leaves.signatures[0]), fixtureSet('fresh-leaves'))).toEqual({
      title: refused,
      detail: 'The 12 signatures of this game come from 12 different leaves, so you know each chain of a leaf at one depth only. When a message digit goes up, the checksum goes down, and one of the 3 checksum digits falls below the only depth that you know. So only a message with exactly the same 67 digits could pass.',
    });
  });

  it('stops the game on a wrong return type, a wrong length, a wrong typecode, an argument to info() or too many calls', async () => {
    const forged = bytes(REUSED.forged_signature);
    const shape = 'forge(oracle) must return two bytes values: the new message, then its 2348-byte LMS signature. End your function with: return message, signature';
    expect(() => readForgery(forged)).toThrow(`forge(oracle) returned one bytes value. ${shape}`);
    for (const raw of [7, 'text', null, [TARGET, forged], { message: TARGET }, { message: TARGET, tag: forged, extra: 1 }, { message: TARGET, signature: forged }]) {
      expect(() => readForgery(raw)).toThrow(shape);
    }
    expect(() => readForgery(asSent('text' as unknown as Uint8Array, forged))).toThrow(`The message must be bytes. ${shape}`);
    expect(() => readForgery(asSent(TARGET, [1, 2] as unknown as Uint8Array))).toThrow(`The signature must be bytes. ${shape}`);
    expect(() => readForgery(asSent(new Uint8Array(0), forged))).toThrow('Wrong length: the message must have 1 to 1024 bytes, but it has 0 bytes.');
    expect(() => readForgery(asSent(new Uint8Array(1025), forged))).toThrow('Wrong length: the message must have 1 to 1024 bytes, but it has 1025 bytes.');
    expect(readForgery(asSent(new Uint8Array(1024), forged)).message).toHaveLength(1024);
    expect(readForgery(asSent(new Uint8Array(1), forged)).signature.leafIndex).toBe(REUSED.q);
    for (const length of [2347, 2349, 0]) {
      expect(() => readForgery(asSent(TARGET, new Uint8Array(length)))).toThrow(
        `Wrong length: an LMS signature for this tree is exactly 2348 bytes, but yours has ${length} bytes. Build it with signature_bytes(q, C, y, path).`,
      );
    }
    expect(() => readForgery(asSent(TARGET, forgedWith((b) => { b[7] = 4; })))).toThrow(
      'Bytes 4 to 7 of the signature must be the LM-OTS type 00000003 (LMOTS_SHA256_N32_W4), but they are 00000004.',
    );
    expect(() => readForgery(asSent(TARGET, forgedWith((b) => { b[2187] = 6; })))).toThrow(
      'Bytes 2184 to 2187 of the signature must be the LMS type 00000005 (LMS_SHA256_M32_H5), but they are 00000006.',
    );
    // The parts land where RFC 8554 section 5.4 puts them.
    const parsed = parseSignature(forged);
    expect(toHex(parsed.C)).toBe(REUSED.forged_signature.slice(16, 80));
    expect(toHex(parsed.otsSignature[66])).toBe(REUSED.forged_signature.slice(2 * (40 + 66 * 32), 2 * (40 + 67 * 32)));
    expect(toHex(parsed.authPath[4])).toBe(REUSED.forged_signature.slice(2 * (2188 + 4 * 32)));
    expect(parsed.otsSignature).toHaveLength(P);
    expect(parseSignature(forgedWith((b) => { b[0] = 1; })).leafIndex).toBe(2 ** 24 + REUSED.q);
    expect((parsed as LmsSignature).authPath).toHaveLength(H);

    const set = fixtureSet('reused-leaf');
    const argument = await createLeafReuseChallenge('reused-leaf', { set });
    await expect(argument.oracles.info('please')).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    await expect(argument.oracles.info(null)).rejects.toThrow('This game has ended');
    for (const empty of [undefined, []]) {
      const game = await createLeafReuseChallenge('reused-leaf', { set });
      await expect(game.oracles.info(empty)).resolves.toMatchObject({ I: set.id });
    }
    const greedy = await createLeafReuseChallenge('reused-leaf', { set });
    for (let call = 0; call < INFO_LIMIT; call += 1) await greedy.oracles.info(null);
    await expect(greedy.oracles.info(null)).rejects.toThrow(`at most ${INFO_LIMIT} calls`);
  });

  it('records the leaves, the answer and both conditions after the game', async () => {
    const game = await createLeafReuseChallenge('reused-leaf', { set: fixtureSet('reused-leaf') });
    const outcome = await game.finish(game.parseResult(asSent(text(REUSED.forged_message), bytes(REUSED.forged_signature))));
    expect(outcome.record).toEqual({
      exercise: 'reused-leaf',
      signer_leaves: Array(SIGNATURES).fill(REUSED.q),
      returned_message: toHex(text(REUSED.forged_message)),
      returned_leaf: REUSED.q,
      returned_randomizer: REUSED.forged_signature.slice(16, 80),
      verifies: true,
      new_message: true,
    });
    // A refused answer on another leaf: the record names that leaf and says that it did not verify.
    const refused = await createLeafReuseChallenge('reused-leaf', { set: fixtureSet('reused-leaf') });
    const other = await refused.finish(refused.parseResult(asSent(text(REUSED.forged_message), forgedWith((b) => { b[3] = 4; }))));
    expect(other.record).toEqual({
      exercise: 'reused-leaf',
      signer_leaves: Array(SIGNATURES).fill(REUSED.q),
      returned_message: toHex(text(REUSED.forged_message)),
      returned_leaf: 4,
      returned_randomizer: REUSED.forged_signature.slice(16, 80),
      verifies: false,
      new_message: true,
    });
    const honest = await createLeafReuseChallenge('fresh-leaves', { set: fixtureSet('fresh-leaves') });
    const lost = await honest.finish(honest.parseResult(asSent(text(MESSAGES[1]), bytes(fixture.fresh_leaves.signatures[1]))));
    expect(lost).toMatchObject({ won: false, title: 'Not a forgery' });
    expect(lost.record).toMatchObject({ exercise: 'fresh-leaves', signer_leaves: Array.from({ length: SIGNATURES }, (_, k) => k), verifies: true, new_message: false });
  });
});
