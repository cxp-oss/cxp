import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  canonicalize,
  canonicalizeJson,
  canonicalizeToBytes,
  compareUtf16CodeUnits,
} from '../src/index.ts';

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

describe('@cxp-js/canonicalize — RFC 8785 (JCS) Known Answer Tests', () => {
  it('KAT-JCS-01: RFC 8785 §3.2.2.3 & Appendix B IEEE 754 number serialization', () => {
    const vectors: Array<[number, string]> = [
      [0, '0'],
      [-0, '0'],
      [1, '1'],
      [-1, '-1'],
      [4.50, '4.5'],
      [2e-3, '0.002'],
      [0.000001, '0.000001'],
      [1e-6, '0.000001'],
      [1e-7, '1e-7'],
      [0.000000000000000000000000001, '1e-27'],
      [1e20, '100000000000000000000'],
      [1e21, '1e+21'],
      [1e30, '1e+30'],
      [333333333.33333329, '333333333.3333333'],
      [9007199254740991, '9007199254740991'],
      [-9007199254740991, '-9007199254740991'],
      [5e-324, '5e-324'],
      [1.7976931348623157e308, '1.7976931348623157e+308'],
    ];

    for (const [input, expected] of vectors) {
      assert.equal(canonicalize(input), expected, `Failed for number ${String(input)}`);
    }

    // RFC 8785 §3.2.2.3 composite array vector
    const rfcArrayInput = '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]}';
    const rfcArrayExpected = '{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}';
    assert.equal(canonicalizeJson(rfcArrayInput), rfcArrayExpected);
  });

  it('KAT-JCS-02: RFC 8785 §3.2.2.2 string escaping and Unicode preservation', () => {
    const input = {
      string: '\u20ac$\x0f\nA\'"\\/',
    };
    const expected = '{"string":"€$\\u000f\\nA\'\\"\\\\/"}';
    assert.equal(canonicalize(input), expected);

    // Control characters U+0000..U+001F
    assert.equal(canonicalize('\x00\x08\x09\x0a\x0c\x0d\x1f'), '"\\u0000\\b\\t\\n\\f\\r\\u001f"');
    // Forward slash MUST NOT be escaped
    assert.equal(canonicalize('https://cxpstandard.com/v1/receipt'), '"https://cxpstandard.com/v1/receipt"');
  });

  it('KAT-JCS-03: RFC 8785 §3.2.3 UTF-16 code unit property key sorting (official vector)', () => {
    // Official RFC 8785 §3.2.3 sorting test object:
    // Surrogate pair U+1F600 (\ud83d\ude00) MUST sort BEFORE U+E000 and U+FB33!
    const unsorted = {
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '1': 'One',
      '\u0080': 'Control',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\u00f6': 'Latin Small Letter O With Diaeresis',
      '\u007f': 'Delete',
      '\ue000': 'Private Use',
      '': 'Empty',
    };

    const canonical = canonicalize(unsorted);
    const expected =
      '{"":"Empty",' +
      '"\\r":"Carriage Return",' +
      '"1":"One",' +
      '"\\u007f":"Delete",' + // wait: U+007F is NOT a control < 0x20, must be raw 0x7F!
      '"\u0080":"Control"}';
    // Verify U+007F is serialized raw (not \u007f) per RFC 8785 §3.2.2.2
    const exactExpected =
      '{"":"Empty",' +
      '"\\r":"Carriage Return",' +
      '"1":"One",' +
      '"\u007f":"Delete",' +
      '"\u0080":"Control",' +
      '"\u00f6":"Latin Small Letter O With Diaeresis",' +
      '"\u20ac":"Euro Sign",' +
      '"\ud83d\ude00":"Emoji: Grinning Face",' +
      '"\ue000":"Private Use",' +
      '"\ufb33":"Hebrew Letter Dalet With Dagesh"}';

    assert.notEqual(canonical, expected);
    assert.equal(canonical, exactExpected);

    // Direct UTF-16 comparator check: U+1F600 (0xD83D 0xDE00) < U+E000 (0xE000) < U+FB33 (0xFB33)
    assert.ok(compareUtf16CodeUnits('\ud83d\ude00', '\ue000') < 0);
    assert.ok(compareUtf16CodeUnits('\ue000', '\ufb33') < 0);
  });

  it('KAT-JCS-04: RFC 8785 §3.2.4 nested structures and whitespace removal', () => {
    const raw = `{
      "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
      "string": "\\u20ac$\\u000F\\nA'\\"\\\\",
      "literals": [null, true, false]
    }`;
    const expected =
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'\\"\\\\"}';
    assert.equal(canonicalizeJson(raw), expected);

    // Verify deterministic UTF-8 bytes & SHA-256 digest
    const bytes = canonicalizeToBytes(JSON.parse(raw));
    assert.equal(Buffer.from(bytes).toString('utf8'), expected);
    assert.equal(
      sha256Hex(bytes),
      'f60810ade975814b7ec57932452d7c48c9e351a2dfb24db5989d860c84acdcc2'
    );
  });

  it('KAT-JCS-05: CXP financial ledger webhook canonicalization determinism', () => {
    const payloadA = {
      event_id: 'evt_0193a8f0c2e1',
      amount_cents: 1250000,
      currency: 'USD',
      settlement: {
        rail: 'FEDNOW',
        value_date: '2026-12-08',
        fee_bps: 0.0,
      },
      type: 'ledger.settlement.finalized',
    };

    const payloadB = {
      type: 'ledger.settlement.finalized',
      settlement: {
        fee_bps: -0.0,
        value_date: '2026-12-08',
        rail: 'FEDNOW',
      },
      currency: 'USD',
      amount_cents: 1.25e6,
      event_id: 'evt_0193a8f0c2e1',
    };

    const expected =
      '{"amount_cents":1250000,"currency":"USD","event_id":"evt_0193a8f0c2e1","settlement":{"fee_bps":0,"rail":"FEDNOW","value_date":"2026-12-08"},"type":"ledger.settlement.finalized"}';

    assert.equal(canonicalize(payloadA), expected);
    assert.equal(canonicalize(payloadB), expected);
    assert.deepEqual(canonicalizeToBytes(payloadA), canonicalizeToBytes(payloadB));
  });

  it('Security edge cases: rejects NaN, Infinity, lone surrogates, circular refs, and duplicate JSON keys', () => {
    assert.throws(() => canonicalize(Number.NaN), RangeError);
    assert.throws(() => canonicalize(Number.POSITIVE_INFINITY), RangeError);
    assert.throws(() => canonicalize(Number.NEGATIVE_INFINITY), RangeError);
    assert.throws(() => canonicalize('\ud800'), RangeError);
    assert.throws(() => canonicalize('\udc00'), RangeError);
    assert.throws(() => canonicalize(undefined), TypeError);
    assert.throws(() => canonicalize(10n), TypeError);

    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    assert.throws(() => canonicalize(cyclic), TypeError);

    // Duplicate JSON object key attack vector
    assert.throws(
      () => canonicalizeJson('{"amount":100,"amount":999999}'),
      /Duplicate JSON object key/
    );
    // Nested duplicate key
    assert.throws(
      () => canonicalizeJson('{"outer":{"a":1,"b":2,"a":3}}'),
      /Duplicate JSON object key/
    );
    // Escaped duplicate key (\u0061 == "a")
    assert.throws(
      () => canonicalizeJson('{"a":1,"\\u0061":2}'),
      /Duplicate JSON object key/
    );

    // Undefined object properties omitted, undefined array elements -> null (JSON semantics)
    assert.equal(canonicalize({ b: undefined, a: [1, undefined, 2] }), '{"a":[1,null,2]}');

    // Deep nesting stack-overflow DoS protection (>128 depth rejected)
    const deepJson = '['.repeat(140) + '1' + ']'.repeat(140);
    assert.throws(() => canonicalizeJson(deepJson), /nesting depth exceeds maximum/);

    // Prototype-key safety: JSON with __proto__ / constructor / prototype keys canonicalizes deterministically without pollution
    const protoJson = '{"prototype":3,"__proto__":1,"constructor":2}';
    assert.equal(canonicalizeJson(protoJson), '{"__proto__":1,"constructor":2,"prototype":3}');
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });
});
