import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reusedLeafSolution from '../python/solutions/reused_leaf.py?raw';
import reusedLeafStarter from '../python/starters/reused_leaf.py?raw';
import {
  INFO_LIMIT,
  LEAVES,
  MESSAGE_LIMIT,
  SIGNATURES,
  SIGNATURE_BYTES,
  createLeafReuseChallenge,
  type Forgery,
} from './challenge/leaf-reuse.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return { message: new Uint8Array(1), tag: new Uint8Array(2348) }; }';

const number = (value: number): string => value.toLocaleString('en-US');

const WON = `Success is the share of fresh games you won. A game counts as won when the lab’s verifier accepts your signature under the root of that game and your message is not one of the ${SIGNATURES} signed messages.`;
const REUSED_SUCCESS = `${WON} The result is about this lab’s signer, which was forced to use one leaf again and again. It does not say that LMS is broken when every leaf signs only once.`;
const FRESH_SUCCESS = `${WON} Here the lab’s signer used every leaf only once, as LMS requires.`;

const INPUT_HINT = `Return two values, the message first: return message, signature. The message has 1 to ${number(MESSAGE_LIMIT)} bytes. The signature is ${number(SIGNATURE_BYTES)} bytes in the layout of RFC 8554, section 5.4. The starter’s signature_bytes(q, C, y, path) builds it.`;

const API_HINT = `def forge(oracle) -> tuple[bytes, bytes]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "I" (16 bytes), "root" (32 bytes) and "signatures", a list of ${SIGNATURES} dictionaries. Each one has "message", "q" (the leaf number), "C" (32 bytes), "y" (a list of 67 values of 32 bytes) and "path" (a list of 5 values of 32 bytes).`;

const BUDGET = `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game. Trying candidates costs no calls, only time: your program has 4 seconds per game.`;

const READING = [
  { href: 'https://doi.org/10.17487/RFC8554', label: 'RFC 8554, sections 4.4, 4.5 and 9.3: the checksum, how a leaf signs, and why one signature alone cannot be forged' },
  { href: 'https://doi.org/10.6028/NIST.SP.800-208', label: 'NIST SP 800-208: the NIST recommendation for stateful hash-based signatures' },
];

const RETURN_SHAPE = `Return shape in this lab: <code>forge</code> returns two values, the new message first and then its signature: <code>return message, signature</code>. Both are bytes, and the signature is the ${number(SIGNATURE_BYTES)}-byte layout of RFC 8554.`;

export const reusedLeaf: StudentExercise<Forgery> = {
  id: 'lms-reused-leaf',
  label: `Forge a signature after one leaf signed ${SIGNATURES} messages`,
  description:
    `The signer’s state was rolled back again and again, so it used the same leaf for all ${SIGNATURES} messages. Every signature is valid, and each one shows the same 67 chains at other depths.`,
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: REUSED_SUCCESS },
  card: {
    construction:
      `The page’s own tree: LMS-SHA256-M32-H5 with LMOTS-SHA256-N32-W4, ${LEAVES} leaves, made by this lab’s code. A leaf signs 67 digits from 0 to 15: 64 digits of a hash of the tree identifier I, the leaf number q, a randomizer C (32 bytes that the signer picks) and the message, then 3 checksum digits. If digit i is d, the signature shows the value of chain i at depth d, and the verifier hashes that value forward to depth 15. The checksum digits go down when the message digits go up.`,
    game:
      `You receive I, the root of the tree (the public key) and ${SIGNATURES} valid signatures that all used one leaf q. Return a message that the signer never signed and a signature for it that the verifier accepts. You choose the randomizer C of your signature yourself. Each C that you try for your message is one candidate.`,
    budget: BUDGET,
    predict:
      `Before you run anything, estimate how many candidates you need. Chain i is known from its lowest depth among the ${SIGNATURES} signatures, and a random candidate passes message digit i with a chance of (16 − that depth) / 16. Use the same rule for the 3 checksum digits as a rough guess, and multiply the 67 chances. Then estimate the same with only 2 of the signatures.`,
    notes: [
      'The starter already has digits(I, q, C, message), the 67 digits that leaf q signs; chain(I, q, i, value, start, stop), which hashes a value of chain i forward; and signature_bytes(q, C, y, path).',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedLeafStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedLeafSolution,
    title: 'Keep the lowest depth of every chain, then try randomizers',
    prediction:
      `Every fresh game should be won. A game needs about 42 candidates on average. The chance that a game needs more than the program’s 5,000 candidates, and so is lost, is below one in a million. With only 2 of the ${SIGNATURES} signatures, the same program wins no game.`,
    explanation:
      `A signature shows chain i at the depth of digit i, and hashing only goes forward. So from ${SIGNATURES} signatures of one leaf you know chain i from its lowest depth up: its floor. Each randomizer C gives your message new digits. When every digit is at least its floor, the 3 checksum digits too, you hash each known value forward from the floor to the new digit. The verifier then reaches the same chain ends as for the signed messages, so it gets the same leaf and the same root. With ${SIGNATURES} signatures the floors are low, so a few dozen candidates are enough. With 2 the floors are high, and the checksum digits fall when the message digits rise, so almost no candidate passes. The signer in the second exercise never uses a leaf twice.`,
  },
  createGame: () => createLeafReuseChallenge('reused-leaf'),
};

export const freshLeaves: StudentExercise<Forgery> = {
  id: 'lms-fresh-leaves',
  label: 'Run the same attack against the lab’s stateful signer',
  description:
    `This signer moves its counter to the next leaf after every signature, as in Section B. The ${SIGNATURES} messages use the leaves 0 to ${SIGNATURES - 1}.`,
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: FRESH_SUCCESS },
  card: {
    construction:
      `The same kind of tree and the same ${SIGNATURES} messages, signed with this lab’s stateful signer. Every signature uses a new leaf, so every leaf signs at most once.`,
    game: 'You receive the same kind of public values as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will forge a signature here.',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedLeafStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedLeafSolution,
    title: 'The same program, against a signer that keeps its state',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Here every leaf signed once, so each chain of a leaf is known at one depth only. If all 64 message digits are at least as high as in that signature, the checksum is at most as high. The checksum digits must not be lower either, so all 67 digits would have to be equal: you would need another message with exactly the same 256-bit hash. The program sees that no leaf signed twice and gives up. The fix is in the signer. The verifier is the same in both exercises.',
  },
  createGame: () => createLeafReuseChallenge('fresh-leaves'),
};

export function mountLmsLedgerChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [reusedLeaf, freshLeaves],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge an LMS signature on a new message from signatures that all used one leaf.',
    intro:
      `In Section C the lab forges a signature for you after one leaf was reused. Here you write that forgery yourself in Python and measure how often it works. A broken signer used one leaf for ${SIGNATURES} messages, so your program sees each chain of that leaf at up to ${SIGNATURES} depths. In the second exercise every leaf signs only once, and the same program should fail.`,
    rules:
      `Every game builds a new tree of ${LEAVES} leaves with the page’s parameter set and signs the same ${SIGNATURES} messages. You win a game when the lab’s verifier accepts your signature under the root of that tree and your message is not one of the ${SIGNATURES} signed messages. An exception, a wrong return type, a wrong length, a wrong typecode or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new tree. Building the tree takes the page a moment before your program starts. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the verifier decided. The secret starts of the chains are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `Write down how many candidates you expect to need with ${SIGNATURES} signatures, and with 2.`,
        'Run the starter without changing it. It sends the first signature, which is valid for the first message, together with a new message. Explain why the verifier refuses it.',
        'Write the forgery for the first exercise. Print the number of candidates in each game and compare it with your estimate.',
        `Use only the first 2 of the ${SIGNATURES} signatures. Measure the success again, and explain what the checksum digits do.`,
        'Run the same program in the second exercise. Name the one rule of the signer that stops the attack.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises, and your estimates next to the measured numbers.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'lms-ledger-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'lms-ledger-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = RETURN_SHAPE;
      }
      // The printed text and the section around it share one name. Give the inner box its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
