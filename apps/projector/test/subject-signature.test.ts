// WHERE A SUBJECT'S SIGNATURE IS READ (Ring 0 spec 445 §3.8) — the chain is declared or it is an error, and a chain
// this machine cannot ask is a refusal with the gap named, never a read somewhere else.
import { describe, expect, it } from 'vitest';
import { privateKeyToAccount } from 'viem/accounts';
import type { Address, Hex } from 'viem';
import { declaredSubjectChain, subjectSignatureAnswer, subjectSignatureCheckFor, type TownRow } from '../src/subject-signature.js';

const TOWNS: TownRow[] = [
  { id: 'faithchain', chainId: 34348, rpcEnv: 'FEDERATION_RPC_URL', universalSignatureValidator: '0xeDd56f500325D4701B9985A34e5Fa6EED6716137' },
  { id: 'hopenet', chainId: 34349, rpcEnv: 'HOPECHAIN_RPC_URL', universalSignatureValidator: '0xC70f4897A92D16a9CF04c1B8646A268cA0fBfE55' },
  { id: 'no-validator', chainId: 7, rpcEnv: 'SEVEN_RPC_URL' },
];

describe('the subject\'s chain', () => {
  it('is declared — absent, empty, zero or not a number is refused, never defaulted', () => {
    for (const bad of [undefined, '', '0', '-1', 'faithchain', '1.5']) expect(() => declaredSubjectChain(bad)).toThrow(/declared, never defaulted/);
    expect(declaredSubjectChain('34349')).toBe(34349);
    expect(declaredSubjectChain(34348)).toBe(34348);
  });

  it('must be a chain the register describes, with a validator and an endpoint this machine has', () => {
    expect(() => subjectSignatureCheckFor(TOWNS, 1, {})).toThrow(/no town in the register for eip155:1/);
    expect(() => subjectSignatureCheckFor(undefined, 34348, {})).toThrow(/no town in the register/);
    expect(() => subjectSignatureCheckFor(TOWNS, 7, { SEVEN_RPC_URL: 'http://x.invalid' })).toThrow(/names no universalSignatureValidator/);
    // The other town's endpoint being set does not make this one reachable: no fall back to the chain at hand.
    expect(() => subjectSignatureCheckFor(TOWNS, 34349, { FEDERATION_RPC_URL: 'http://x.invalid' })).toThrow(/HOPECHAIN_RPC_URL is not set/);
    expect(typeof subjectSignatureCheckFor(TOWNS, 34349, { HOPECHAIN_RPC_URL: 'http://x.invalid' })).toBe('function');
  });
});

describe('the subject is judged by what its address is (spec 448 §0, review M-3)', () => {
  const key = privateKeyToAccount(('0x' + '33'.repeat(32)) as Hex);
  const other = privateKeyToAccount(('0x' + '44'.repeat(32)) as Hex);
  const VALIDATOR = TOWNS[0]!.universalSignatureValidator as Address;
  const digest = ('0x' + '7e'.repeat(32)) as Hex;
  const DESIGNATOR = ('0xef0100' + 'ab'.repeat(20)) as Hex;
  /** A chain whose validator says yes to everything — what a designator's attached code can be made to say. */
  const yesMan = (code: Hex | undefined, log: string[]) => ({ getCode: async () => code, readContract: async () => { log.push('validator'); return true; } });

  it('a designator is judged by ECDSA only: its own signature holds, another key\'s does not, and the validator is never asked', async () => {
    const log: string[] = [];
    const mine = await key.sign({ hash: digest });
    const theirs = await other.sign({ hash: digest });
    expect(await subjectSignatureAnswer(yesMan(DESIGNATOR, log), VALIDATOR, key.address, digest, mine)).toBe(true);
    expect(await subjectSignatureAnswer(yesMan(DESIGNATOR, log), VALIDATOR, key.address, digest, theirs)).toBe(false);
    expect(log).toEqual([]);
  });

  it('any other account is asked of the validator, and a failed read throws rather than answering invalid', async () => {
    const log: string[] = [];
    expect(await subjectSignatureAnswer(yesMan(undefined, log), VALIDATOR, key.address, digest, await other.sign({ hash: digest }))).toBe(true);
    expect(log).toEqual(['validator']);
    await expect(subjectSignatureAnswer({ getCode: async () => undefined, readContract: async () => { throw new Error('rpc down'); } }, VALIDATOR, key.address, digest, '0x')).rejects.toThrow('rpc down');
  });
});
