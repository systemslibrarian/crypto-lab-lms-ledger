/**
 * Challenge game: forge an LMS signature from signatures that all used one leaf.
 *
 * Every game builds a new tree with the lab's own `generateLmsTree()`, which is the page's parameter
 * set LMS-SHA256-M32-H5 with LMOTS-SHA256-N32-W4. It then signs the same 12 messages. In the first
 * exercise the signer is forced to use one leaf for all of them (`lmsSignForceReuse`, the signer of
 * Section C). In the second exercise the signer is the lab's stateful `lmsSign`, which moves to the
 * next leaf after every signature. The student's program receives only public values: I, the root
 * and the 12 signatures. Its answer is a new message and a signature in the byte layout of RFC 8554
 * section 5.4, and the lab's own `lmsVerify` decides. Nothing here re-implements a hash chain, the
 * checksum or the Merkle path; this file only reads and writes the RFC byte layout.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  H,
  N,
  P,
  W,
  concat,
  generateLmsTree,
  lmsSign,
  lmsSignForceReuse,
  lmsVerify,
  rfcLmsSignatureSizeBytes,
  toHex,
  type LmsSignature,
  type LmsTree,
} from '../lms.ts';

/** Which signer made the 12 signatures: one forced to reuse a leaf, or the lab's stateful one. */
export type Signer = 'reused-leaf' | 'fresh-leaves';

/** `oracle.info()` is free and returns the same values every time within one game. */
export const INFO_LIMIT = 8;
/** How many messages the signer signs in every game. */
export const SIGNATURES = 12;
/** The forged message has 1 to this many bytes. */
export const MESSAGE_LIMIT = 1024;
/** Leaves in the page's tree, numbered 0 to 31. */
export const LEAVES = 1 << H;
/** RFC 8554 typecodes of the page's parameter set: LMS_SHA256_M32_H5 and LMOTS_SHA256_N32_W4. */
export const LMS_TYPECODE = 5;
export const LMOTS_TYPECODE = 3;
/** u32(q) || u32(otstype) || C || y[0..p-1] || u32(type) || path[0..h-1]: 2,348 bytes. */
export const SIGNATURE_BYTES = rfcLmsSignatureSizeBytes(W, H);
/** The messages that the signer signs in every game. */
export const MESSAGES: readonly string[] = Array.from({ length: SIGNATURES }, (_, k) => `Firmware update 3.0.${k}`);

/** The LMS typecode for each tree height that this file can read: RFC 8554, Table 2 (names and heights) and Table 5 (typecodes). */
const LMS_TYPECODES: Readonly<Record<number, number>> = { [H]: LMS_TYPECODE, 10: 6 };

const encoder = new TextEncoder();
const u32 = (value: number): Uint8Array => Uint8Array.of(value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
const readU32 = (bytes: Uint8Array, at: number): number =>
  ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => toHex(a) === toHex(b);

/** One game's public key, its messages and its signatures. */
export interface SignedSet {
  readonly signer: Signer;
  /** The 16-byte tree identifier I. */
  readonly id: Uint8Array;
  /** The public key T[1], the root of the tree. */
  readonly root: Uint8Array;
  readonly messages: readonly Uint8Array[];
  readonly signatures: readonly LmsSignature[];
  /** The leaf that every signature used, or null when the signer moved on after each one. */
  readonly reusedLeaf: number | null;
}

export interface SignOptions {
  /** A fixed tree for tests. Real games always build a new one. */
  readonly tree?: LmsTree;
  /** A fixed leaf for tests. Real games pick one at random. */
  readonly leaf?: number;
}

/** A leaf from 0 to 31, every one equally likely. */
function randomLeaf(): number {
  return globalThis.crypto.getRandomValues(new Uint8Array(1))[0] % LEAVES;
}

/** Build a tree and sign the 12 messages with one signer, using the lab's own signing code. */
export async function signSet(signer: Signer, options: SignOptions = {}): Promise<SignedSet> {
  const tree = options.tree ?? await generateLmsTree();
  const messages = MESSAGES.map((text) => encoder.encode(text));
  const signatures: LmsSignature[] = [];
  if (signer === 'reused-leaf') {
    const leaf = options.leaf ?? randomLeaf();
    for (const message of messages) signatures.push((await lmsSignForceReuse(tree, message, leaf)).signature);
    return { signer, id: tree.id, root: tree.root, messages, signatures, reusedLeaf: leaf };
  }
  for (const message of messages) signatures.push((await lmsSign(tree, message)).signature);
  return { signer, id: tree.id, root: tree.root, messages, signatures, reusedLeaf: null };
}

/** Write a signature in the byte layout of RFC 8554 section 5.4. */
export function serializeSignature(signature: LmsSignature, h: number = H): Uint8Array {
  return concat(
    u32(signature.leafIndex),
    u32(LMOTS_TYPECODE),
    signature.C,
    ...signature.otsSignature,
    u32(LMS_TYPECODES[h]),
    ...signature.authPath,
  );
}

/** The length of a signature for a tree of height h, with the page's LM-OTS parameter set. */
export const signatureBytes = (h: number): number => rfcLmsSignatureSizeBytes(W, h);

/**
 * Read a signature in the byte layout of RFC 8554 section 5.4. A wrong length or a wrong typecode
 * is refused with a sentence for the student. The leaf number q is not checked here: the verifier
 * refuses a leaf that the tree does not have.
 */
export function parseSignature(bytes: Uint8Array, h: number = H): LmsSignature {
  const length = signatureBytes(h);
  if (bytes.length !== length) {
    throw new Error(`Wrong length: an LMS signature for this tree is exactly ${length} bytes, but yours has ${bytes.length} bytes. Build it with signature_bytes(q, C, y, path).`);
  }
  const otsType = readU32(bytes, 4);
  if (otsType !== LMOTS_TYPECODE) {
    throw new Error(`Bytes 4 to 7 of the signature must be the LM-OTS type 00000003 (LMOTS_SHA256_N32_W4), but they are ${toHex(bytes.subarray(4, 8))}.`);
  }
  const typeAt = 8 + N * (P + 1);
  if (readU32(bytes, typeAt) !== LMS_TYPECODES[h]) {
    const expected = toHex(u32(LMS_TYPECODES[h]));
    throw new Error(`Bytes ${typeAt} to ${typeAt + 3} of the signature must be the LMS type ${expected} (LMS_SHA256_M32_H${h}), but they are ${toHex(bytes.subarray(typeAt, typeAt + 4))}.`);
  }
  const value = (at: number): Uint8Array => bytes.slice(at, at + N);
  return {
    leafIndex: readU32(bytes, 0),
    C: value(8),
    otsSignature: Array.from({ length: P }, (_, i) => value(8 + N + N * i)),
    authPath: Array.from({ length: h }, (_, level) => value(typeAt + 4 + N * level)),
  };
}

/** The student's answer: a message and the signature that should go with it. */
export interface Forgery {
  readonly message: Uint8Array;
  readonly signature: LmsSignature;
}

const SHAPE = `forge(oracle) must return two bytes values: the new message, then its ${SIGNATURE_BYTES}-byte LMS signature. End your function with: return message, signature`;

/** Read the answer strictly. Every refusal here ends the game as an error, never as a loss. */
export function readForgery(raw: unknown): Forgery {
  if (raw instanceof Uint8Array) {
    throw new Error(`forge(oracle) returned one bytes value. ${SHAPE}`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(SHAPE);
  }
  const keys = Reflect.ownKeys(raw);
  const prototype: unknown = Object.getPrototypeOf(raw);
  if ((prototype !== Object.prototype && prototype !== null) || keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) {
    throw new Error(SHAPE);
  }
  const { message, tag } = raw as { message: unknown; tag: unknown };
  if (!(message instanceof Uint8Array)) throw new Error(`The message must be bytes. ${SHAPE}`);
  if (!(tag instanceof Uint8Array)) throw new Error(`The signature must be bytes. ${SHAPE}`);
  if (message.length < 1 || message.length > MESSAGE_LIMIT) {
    throw new Error(`Wrong length: the message must have 1 to ${MESSAGE_LIMIT} bytes, but it has ${message.length} bytes.`);
  }
  return { message, signature: parseSignature(tag) };
}

export interface ForgeryEvaluation {
  /** The lab's lmsVerify accepted the signature on the message under this game's public key. */
  readonly verifies: boolean;
  /** The message is not one of the messages that the signer signed in this game. */
  readonly newMessage: boolean;
  readonly won: boolean;
}

/** Hand the answer to the lab's verifier and state each win condition separately. */
export async function evaluateForgery(answer: Forgery, set: SignedSet): Promise<ForgeryEvaluation> {
  const verifies = await lmsVerify(answer.message, answer.signature, set.id, set.root, W, H);
  const newMessage = !set.messages.some((signed) => sameBytes(signed, answer.message));
  return { verifies, newMessage, won: verifies && newMessage };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  set: SignedSet,
  answer: Forgery,
): { readonly title: string; readonly detail: string } {
  const leaf = answer.signature.leafIndex;
  if (result.won) {
    return {
      title: 'Forged signature accepted',
      detail: `The lab’s verifier accepted your signature on a message that the signer never signed. It hashed each of your ${P} values to the end of its chain, and the path from leaf ${leaf} led to the public root.`,
    };
  }
  if (!result.verifies) {
    let detail: string;
    if (leaf >= LEAVES) {
      detail = `Your signature names leaf ${leaf}, but this tree has ${LEAVES} leaves, numbered 0 to ${LEAVES - 1}. The first 4 bytes of a signature are the leaf number q.`;
    } else if (set.reusedLeaf === null) {
      detail = `The ${SIGNATURES} signatures of this game come from ${SIGNATURES} different leaves, so you know each chain of a leaf at one depth only. When a message digit goes up, the checksum goes down, and one of the 3 checksum digits falls below the only depth that you know. So only a message with exactly the same 67 digits could pass.`;
    } else if (leaf !== set.reusedLeaf) {
      detail = `Your signature names leaf ${leaf}, but the signer reused leaf ${set.reusedLeaf}. Only the chains of leaf ${set.reusedLeaf} are known at low depths.`;
    } else {
      detail = `The verifier hashed each of your values to the end of its chain, and the result does not match leaf ${leaf}. Each of the ${P} digits of your message, the 3 checksum digits too, must be at least the lowest depth that the signatures show for that chain. Then hash each value forward from that depth to your digit.`;
    }
    return { title: 'The verifier refused this signature', detail };
  }
  return {
    title: 'Not a forgery',
    detail: `The signer itself signed this message, so its signature proves nothing new. Return a message that is not one of the ${SIGNATURES} signed messages.`,
  };
}

/** What `oracle.info()` discloses: the public values only. */
export function publicValues(set: SignedSet): WireValue {
  return {
    I: set.id.slice(),
    root: set.root.slice(),
    signatures: set.signatures.map((signature, k) => ({
      message: set.messages[k].slice(),
      q: signature.leafIndex,
      C: signature.C.slice(),
      y: signature.otsSignature.map((value) => value.slice()),
      path: signature.authPath.map((value) => value.slice()),
    })),
  };
}

export interface LeafReuseOptions {
  /** Fixed signatures for tests. Real games always build a new tree and sign again. */
  readonly set?: SignedSet;
}

/** One fresh game for the browser Challenge. */
export async function createLeafReuseChallenge(
  signer: Signer,
  options: LeafReuseOptions = {},
): Promise<StudentGame<Forgery>> {
  const set = options.set ?? await signSet(signer);
  return createBudgetedGame<Forgery>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicValues(set);
        },
      },
    },
    parseResult: readForgery,
    async judge(answer: Forgery): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, set);
      return {
        won: result.won,
        ...explainForgery(result, set, answer),
        record: {
          exercise: signer,
          signer_leaves: set.signatures.map((signature) => signature.leafIndex),
          returned_message: toHex(answer.message),
          returned_leaf: answer.signature.leafIndex,
          returned_randomizer: toHex(answer.signature.C),
          verifies: result.verifies,
          new_message: result.newMessage,
        },
      };
    },
  });
}
