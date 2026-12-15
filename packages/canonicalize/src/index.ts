/**
 * @cxp-js/canonicalize — RFC 8785 (JSON Canonicalization Scheme) implementation with no third-party runtime dependencies.
 *
 * Implements:
 * - RFC 8785 §3.2.2.1: Whitespace removal
 * - RFC 8785 §3.2.2.2: String serialization & minimal escaping (with I-JSON lone-surrogate rejection)
 * - RFC 8785 §3.2.2.3: IEEE 754 ECMAScript Number serialization (-0 -> "0", rejects NaN/Infinity)
 * - RFC 8785 §3.2.3:   Object property sorting by UTF-16 code unit order
 *
 * Runtime dependencies: none ("dependencies": {}).
 */

const textEncoder = new TextEncoder();
const MAX_JSON_DEPTH = 128;

export interface CanonicalizeJsonOptions {
  /**
   * When true (default), rejects JSON objects containing duplicate member names
   * at the same nesting level before canonicalizing (RFC 7493 / I-JSON safety).
   */
  readonly rejectDuplicateKeys?: boolean;
}

/**
 * Compares two strings strictly by UTF-16 code unit values as mandated by RFC 8785 §3.2.3.
 * Note: This intentionally differs from Unicode code point (UTF-8) order for characters
 * above U+FFFF vs U+E000..U+FFFF (surrogate pairs sort before U+E000).
 */
export function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

/**
 * Serializes a JavaScript string per RFC 8785 §3.2.2.2.
 * Rejects lone UTF-16 surrogates to enforce valid UTF-8 / I-JSON output.
 */
function serializeString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    // Validate UTF-16 surrogate pairs (reject lone surrogates per RFC 7493 / RFC 8785 §3.2.2.2)
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) {
        throw new RangeError(`Unpaired high surrogate U+${code.toString(16).toUpperCase()} at index ${i}`);
      }
      const low = value.charCodeAt(i + 1);
      if (low < 0xdc00 || low > 0xdfff) {
        throw new RangeError(`Unpaired high surrogate U+${code.toString(16).toUpperCase()} at index ${i}`);
      }
      out += value.charAt(i) + value.charAt(i + 1);
      i++;
      continue;
    }

    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new RangeError(`Unpaired low surrogate U+${code.toString(16).toUpperCase()} at index ${i}`);
    }

    switch (code) {
      case 0x08:
        out += '\\b';
        break;
      case 0x09:
        out += '\\t';
        break;
      case 0x0a:
        out += '\\n';
        break;
      case 0x0c:
        out += '\\f';
        break;
      case 0x0d:
        out += '\\r';
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += '\\\\';
        break;
      default:
        if (code < 0x20) {
          out += '\\u00' + code.toString(16).padStart(2, '0');
        } else {
          out += value.charAt(i);
        }
        break;
    }
  }
  return out + '"';
}

/**
 * Serializes an IEEE 754 number per RFC 8785 §3.2.2.3 & Appendix B.
 * ECMAScript Number.prototype.toString() implements the exact normative algorithm.
 */
function serializeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new RangeError(`RFC 8785 forbids non-finite number: ${String(value)}`);
  }
  if (Object.is(value, -0) || value === 0) {
    return '0';
  }
  return value.toString();
}

function serializeValue(value: unknown, ancestors: Set<object>, depth: number): string {
  if (depth > MAX_JSON_DEPTH) {
    throw new RangeError(`RFC 8785: JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH}`);
  }
  if (value === null) {
    return 'null';
  }

  // Respect standard JSON toJSON() hooks (e.g., Date objects)
  if (typeof value === 'object' && typeof (value as { toJSON?: unknown }).toJSON === 'function') {
    value = (value as { toJSON: () => unknown }).toJSON();
    if (value === null) {
      return 'null';
    }
  }

  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return serializeNumber(value);
    case 'string':
      return serializeString(value);
    case 'bigint':
      throw new TypeError('RFC 8785 cannot canonicalize BigInt values directly; encode as JSON string or safe number');
    case 'undefined':
    case 'function':
    case 'symbol':
      throw new TypeError(`Cannot canonicalize top-level value of type ${typeof value}`);
    case 'object': {
      const obj = value as Record<string, unknown> | unknown[];
      if (ancestors.has(obj)) {
        throw new TypeError('Cannot canonicalize circular structure');
      }
      ancestors.add(obj);
      try {
        if (Array.isArray(obj)) {
          const items: string[] = new Array(obj.length);
          for (let i = 0; i < obj.length; i++) {
            const elem = obj[i];
            if (elem === undefined || typeof elem === 'function' || typeof elem === 'symbol') {
              items[i] = 'null';
            } else {
              items[i] = serializeValue(elem, ancestors, depth + 1);
            }
          }
          return '[' + items.join(',') + ']';
        }

        const keys = Object.keys(obj).sort(compareUtf16CodeUnits);
        const members: string[] = [];
        for (const key of keys) {
          const propVal = obj[key];
          if (propVal === undefined || typeof propVal === 'function' || typeof propVal === 'symbol') {
            continue;
          }
          members.push(serializeString(key) + ':' + serializeValue(propVal, ancestors, depth + 1));
        }
        return '{' + members.join(',') + '}';
      } finally {
        ancestors.delete(obj);
      }
    }
  }
  // Every `typeof` case is handled above; this keeps the return type total if a
  // future edit adds a branch without a return.
  throw new TypeError(`Cannot canonicalize value of type ${typeof value}`);
}

/**
 * Validates that a JSON text string contains no duplicate object keys at any nesting level.
 * Prevents JSON parser-differential attacks (where Signer and Verifier pick different values
 * for a duplicated key).
 */
function assertNoDuplicateKeys(jsonText: string): void {
  let pos = 0;
  const len = jsonText.length;

  function skipWs(): void {
    while (pos < len) {
      const ch = jsonText.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function readString(): string {
    const start = pos;
    pos++; // skip opening '"'
    while (pos < len) {
      const ch = jsonText.charCodeAt(pos);
      if (ch === 0x5c) {
        pos += 2; // skip escaped char (or \uXXXX handled by JSON.parse below)
        continue;
      }
      if (ch === 0x22) {
        pos++;
        return JSON.parse(jsonText.slice(start, pos)) as string;
      }
      pos++;
    }
    throw new SyntaxError('Unterminated JSON string');
  }

  function scanValue(depth: number): void {
    if (depth > MAX_JSON_DEPTH) {
      throw new RangeError(`RFC 8785: JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH}`);
    }
    skipWs();
    if (pos >= len) {
      throw new SyntaxError('Unexpected end of JSON input');
    }
    const ch = jsonText.charCodeAt(pos);
    if (ch === 0x7b) {
      // '{'
      pos++;
      skipWs();
      const seen = new Set<string>();
      if (pos < len && jsonText.charCodeAt(pos) === 0x7d) {
        pos++;
        return;
      }
      while (pos < len) {
        skipWs();
        if (jsonText.charCodeAt(pos) !== 0x22) {
          throw new SyntaxError(`Expected string key at position ${pos}`);
        }
        const key = readString();
        if (seen.has(key)) {
          throw new SyntaxError(`Duplicate JSON object key rejected by CXP/I-JSON rules: ${JSON.stringify(key)}`);
        }
        seen.add(key);
        skipWs();
        if (jsonText.charCodeAt(pos) !== 0x3a) {
          throw new SyntaxError(`Expected ':' at position ${pos}`);
        }
        pos++;
        scanValue(depth + 1);
        skipWs();
        const next = jsonText.charCodeAt(pos);
        if (next === 0x2c) {
          pos++;
          continue;
        }
        if (next === 0x7d) {
          pos++;
          return;
        }
        throw new SyntaxError(`Expected ',' or '}' at position ${pos}`);
      }
      throw new SyntaxError('Unterminated JSON object');
    }
    if (ch === 0x5b) {
      // '['
      pos++;
      skipWs();
      if (pos < len && jsonText.charCodeAt(pos) === 0x5d) {
        pos++;
        return;
      }
      while (pos < len) {
        scanValue(depth + 1);
        skipWs();
        const next = jsonText.charCodeAt(pos);
        if (next === 0x2c) {
          pos++;
          continue;
        }
        if (next === 0x5d) {
          pos++;
          return;
        }
        throw new SyntaxError(`Expected ',' or ']' at position ${pos}`);
      }
      throw new SyntaxError('Unterminated JSON array');
    }
    if (ch === 0x22) {
      readString();
      return;
    }
    // Literal or number token: advance until delimiter/whitespace
    while (pos < len) {
      const c = jsonText.charCodeAt(pos);
      if (
        c === 0x20 ||
        c === 0x09 ||
        c === 0x0a ||
        c === 0x0d ||
        c === 0x2c ||
        c === 0x5d ||
        c === 0x7d
      ) {
        break;
      }
      pos++;
    }
  }

  scanValue(0);
}

/**
 * Canonicalizes a JavaScript JSON-compatible value into an RFC 8785 (JCS) canonical string.
 */
export function canonicalize(value: unknown): string {
  return serializeValue(value, new Set<object>(), 0);
}

/**
 * Canonicalizes a JavaScript JSON-compatible value into UTF-8 bytes per RFC 8785 (JCS).
 */
export function canonicalizeToBytes(value: unknown): Uint8Array {
  return textEncoder.encode(canonicalize(value));
}

/**
 * Parses a raw JSON text string and returns its RFC 8785 (JCS) canonical string.
 * By default rejects duplicate object keys to prevent JSON parser-differential attacks.
 */
export function canonicalizeJson(jsonText: string, options: CanonicalizeJsonOptions = {}): string {
  const rejectDuplicateKeys = options.rejectDuplicateKeys ?? true;
  if (rejectDuplicateKeys) {
    assertNoDuplicateKeys(jsonText);
  }
  const parsed: unknown = JSON.parse(jsonText);
  return canonicalize(parsed);
}
