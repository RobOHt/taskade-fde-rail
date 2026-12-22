import { createHash, createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import rawCases from '../../evals/cases.json';
import {
  canonicalJson,
  hmacSha256Hex,
  sha256Hex,
  timingSafeEqualStr,
} from './sha256.ts';
import {
  executeOperation,
  runEvalSuite,
  type EvalCase,
} from './taskadeFdeEngine.ts';

const evalCases = rawCases as unknown as EvalCase[];

describe('sha256, hmacSha256, canonicalJson & timingSafeEqualStr primitives', () => {
  it('computes standard NIST SHA-256 vectors accurately', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');

    const utf8Sample = 'Taskade FDE Rail — Genesis & MCP audit ✓ 2026-12-22';
    const nodeDigest = createHash('sha256').update(utf8Sample, 'utf8').digest('hex');
    expect(sha256Hex(utf8Sample)).toBe(nodeDigest);
  });

  it('computes standard RFC 4231 and long-key HMAC-SHA256 vectors accurately', () => {
    // RFC 4231 Test Case 2
    expect(hmacSha256Hex('Jefe', 'what do ya want for nothing?')).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    );
    // Standard quick brown fox vector
    expect(
      hmacSha256Hex('key', 'The quick brown fox jumps over the lazy dog'),
    ).toBe('f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');

    // Empty secret (reproduces n8n empty-secret signing vector)
    const emptyExpected = createHmac('sha256', '')
      .update('1797954000.{"event":"task.due"}', 'utf8')
      .digest('hex');
    expect(hmacSha256Hex('', '1797954000.{"event":"task.due"}')).toBe(emptyExpected);

    // Key longer than 64-byte SHA-256 block size
    const longKey = 'whsec_'.repeat(20);
    const payload = '1797954000.{"ok":true}';
    const longKeyExpected = createHmac('sha256', longKey)
      .update(payload, 'utf8')
      .digest('hex');
    expect(hmacSha256Hex(longKey, payload)).toBe(longKeyExpected);
  });

  it('serializes objects deterministically with sorted keys and drops undefined fields', () => {
    expect(
      canonicalJson({
        z: 1,
        a: 'hello',
        dropMe: undefined,
        nested: { b: true, a: [3, null, { d: 4, c: 3 }] },
      }),
    ).toBe('{"a":"hello","nested":{"a":[3,null,{"c":3,"d":4}],"b":true},"z":1}');
    expect(canonicalJson(null)).toBe('null');
    expect(canonicalJson(false)).toBe('false');
  });

  it('compares UTF-8 strings in constant time via timingSafeEqualStr', () => {
    expect(timingSafeEqualStr('sha256=abcdef', 'sha256=abcdef')).toBe(true);
    expect(timingSafeEqualStr('', '')).toBe(true);
    expect(timingSafeEqualStr('sha256=abcdef', 'sha256=abcdeg')).toBe(false);
    expect(timingSafeEqualStr('sha256=abcdef', 'sha256=abcde')).toBe(false);
    expect(timingSafeEqualStr('αβγ', 'αβγ')).toBe(true);
    expect(timingSafeEqualStr('αβγ', 'αβδ')).toBe(false);
  });
});

describe('Taskade FDE Rail — 60-case evals/cases.json individual verification', () => {
  for (const evalCase of evalCases) {
    it(`${evalCase.id} [${evalCase.operation}]: ${evalCase.description}`, () => {
      const output = executeOperation(evalCase.operation, evalCase.input) as Record<
        string,
        unknown
      >;
      const mismatches: string[] = [];
      for (const [key, expected] of Object.entries(evalCase.expect)) {
        const actual = output[key];
        if (canonicalJson(actual) !== canonicalJson(expected)) {
          mismatches.push(
            `${key}: expected ${canonicalJson(expected)}, got ${canonicalJson(actual)}`,
          );
        }
      }
      expect(mismatches).toEqual([]);
    });
  }
});

describe('Taskade FDE Rail — Full 60-case runEvalSuite parity digest', () => {
  it('passes all 60 cases with 0 failures and produces a deterministic 64-char SHA-256 digest', () => {
    const suite = runEvalSuite(evalCases);
    console.log(`[TASKADE_FDE_RAIL_60_CASE_SHA256] ${suite.sha256}`);

    expect(suite.total).toBe(60);
    expect(suite.passed).toBe(60);
    expect(suite.failed).toBe(0);
    expect(suite.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(suite.outcomes.every((o) => o.passed)).toBe(true);

    // Determinism sanity check
    const secondRun = runEvalSuite(evalCases);
    expect(secondRun.sha256).toBe(suite.sha256);
  });
});
