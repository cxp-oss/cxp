/**
 * Internal RFC 8785 (JCS) canonicalizer for @cxp-js/sign.
 *
 * Kept in-house so @cxp-js/sign maintains strictly `"dependencies": {}` in package.json
 * when published standalone.
 * Byte-for-byte identical in behavior to @cxp-js/canonicalize.
 *
 * SPDX-License-Identifier: MIT
 */

import { createHash } from "node:crypto";

const utf8Encoder = new TextEncoder();
const MAX_JSON_DEPTH = 128;

export interface CanonicalizeJsonOptions {
  /**
   * When true (default), rejects JSON objects containing duplicate member names
   * at the same nesting level before canonicalizing (RFC 7493 / I-JSON safety).
   */
  readonly rejectDuplicateKeys?: boolean;
}

export function compareUtf16CodeUnits(a: string, b: string): number {
  const minLength = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < minLength; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

function serializeString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) {
        throw new RangeError(
          `RFC 8785: Unpaired high surrogate U+${code.toString(16).toUpperCase()} at index ${i}`
        );
      }
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new RangeError(
          `RFC 8785: Unpaired high surrogate U+${code.toString(16).toUpperCase()} at index ${i}`
        );
      }
      out += value[i]! + value[i + 1]!;
      i++;
      continue;
    }

    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new RangeError(
        `RFC 8785: Unpaired low surrogate U+${code.toString(16).toUpperCase()} at index ${i}`
      );
    }

    switch (code) {
      case 0x08:
        out += "\\b";
        break;
      case 0x09:
        out += "\\t";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0d:
        out += "\\r";
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += "\\\\";
        break;
      default:
        if (code < 0x20) {
          out += `\\u00${code.toString(16).padStart(2, "0")}`;
        } else {
          out += value[i]!;
        }
        break;
    }
  }
  out += '"';
  return out;
}

function serializeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new RangeError(
      `RFC 8785: Non-finite number (${String(value)}) cannot be canonicalized`
    );
  }
  if (Object.is(value, -0) || value === 0) {
    return "0";
  }
  return value.toString();
}

function serializeValue(value: unknown, ancestors: WeakSet<object>, depth: number): string {
  if (depth > MAX_JSON_DEPTH) {
    throw new RangeError(`RFC 8785: JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH}`);
  }
  if (value === null) {
    return "null";
  }

  if (
    typeof value === "object" &&
    typeof (value as { toJSON?: unknown }).toJSON === "function"
  ) {
    value = (value as { toJSON: () => unknown }).toJSON();
    if (value === null) {
      return "null";
    }
  }

  const valueType = typeof value;
  if (valueType === "boolean") {
    return value ? "true" : "false";
  }
  if (valueType === "number") {
    return serializeNumber(value as number);
  }
  if (valueType === "string") {
    return serializeString(value as string);
  }
  if (valueType !== "object") {
    throw new TypeError(
      `RFC 8785: Unsupported value of type "${valueType}" cannot be canonicalized`
    );
  }

  const obj = value as Record<string, unknown>;
  if (ancestors.has(obj)) {
    throw new TypeError("RFC 8785: Circular reference detected");
  }

  ancestors.add(obj);
  try {
    if (Array.isArray(obj)) {
      const parts: string[] = new Array(obj.length);
      for (let i = 0; i < obj.length; i++) {
        const elem = obj[i];
        if (
          elem === undefined ||
          typeof elem === "function" ||
          typeof elem === "symbol"
        ) {
          parts[i] = "null";
        } else {
          parts[i] = serializeValue(elem, ancestors, depth + 1);
        }
      }
      return `[${parts.join(",")}]`;
    }

    const keys = Object.keys(obj).sort(compareUtf16CodeUnits);
    const entries: string[] = [];
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i]!;
      const propVal = obj[key];
      if (
        propVal === undefined ||
        typeof propVal === "function" ||
        typeof propVal === "symbol"
      ) {
        continue;
      }
      entries.push(`${serializeString(key)}:${serializeValue(propVal, ancestors, depth + 1)}`);
    }
    return `{${entries.join(",")}}`;
  } finally {
    ancestors.delete(obj);
  }
}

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
    pos++;
    while (pos < len) {
      const ch = jsonText.charCodeAt(pos);
      if (ch === 0x5c) {
        pos += 2;
        continue;
      }
      if (ch === 0x22) {
        pos++;
        return JSON.parse(jsonText.slice(start, pos)) as string;
      }
      pos++;
    }
    throw new SyntaxError("Unterminated JSON string");
  }

  function scanValue(depth: number): void {
    if (depth > MAX_JSON_DEPTH) {
      throw new RangeError(`RFC 8785: JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH}`);
    }
    skipWs();
    if (pos >= len) {
      throw new SyntaxError("Unexpected end of JSON input");
    }
    const ch = jsonText.charCodeAt(pos);
    if (ch === 0x7b) {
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
          throw new SyntaxError(
            `Duplicate JSON object key rejected by CXP/I-JSON rules: ${JSON.stringify(key)}`
          );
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
      throw new SyntaxError("Unterminated JSON object");
    }
    if (ch === 0x5b) {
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
      throw new SyntaxError("Unterminated JSON array");
    }
    if (ch === 0x22) {
      readString();
      return;
    }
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

export function canonicalize(value: unknown): string {
  return serializeValue(value, new WeakSet<object>(), 0);
}

export function canonicalizeToBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(canonicalize(value));
}

export function canonicalizeBytes(value: unknown): Uint8Array {
  return canonicalizeToBytes(value);
}

export function canonicalizeJson(
  jsonText: string,
  options: CanonicalizeJsonOptions = {}
): string {
  const rejectDuplicateKeys = options.rejectDuplicateKeys ?? true;
  if (rejectDuplicateKeys) {
    assertNoDuplicateKeys(jsonText);
  }
  const parsed: unknown = JSON.parse(jsonText);
  return canonicalize(parsed);
}

export function canonicalSha256Hex(value: unknown): string {
  return createHash("sha256").update(canonicalizeToBytes(value)).digest("hex");
}
