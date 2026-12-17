/**
 * Strict RFC 8785 JSON Canonicalization Scheme (JCS) matching
 * github.com/dnsid-ai/dnsid-go/log/c2sptlog/json.go.
 */

export const MAX_JSON_INTEGER = 9007199254740991; // 2^53 - 1

function compareUTF16(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function escapeJCSString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += str[i] + str[i + 1];
        i++;
        continue;
      }
      throw new Error('jcs: lone high surrogate in string');
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error('jcs: lone low surrogate in string');
    }
    switch (code) {
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += '\\\\';
        break;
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
      default:
        if (code < 0x20) {
          out += '\\u00' + code.toString(16).padStart(2, '0');
        } else {
          out += str[i];
        }
    }
  }
  return out + '"';
}

function serializeValue(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'string') return escapeJCSString(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('jcs: non-finite JSON number');
    }
    if (Number.isInteger(value) && (value < -MAX_JSON_INTEGER || value > MAX_JSON_INTEGER)) {
      throw new Error('jcs: integer outside safe JSON range');
    }
    if (Object.is(value, -0) || value === 0) return '0';
    return String(value);
  }
  if (t === 'bigint') {
    if (value < BigInt(-MAX_JSON_INTEGER) || value > BigInt(MAX_JSON_INTEGER)) {
      throw new Error('jcs: bigint outside safe JSON range');
    }
    return value.toString(10);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(serializeValue).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort(compareUTF16);
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) {
        throw new Error(`jcs: undefined value for key ${JSON.stringify(k)}`);
      }
      parts.push(escapeJCSString(k) + ':' + serializeValue(value[k]));
    }
    return '{' + parts.join(',') + '}';
  }
  throw new Error(`jcs: unsupported value type ${t}`);
}

export function canonicalizeJSON(value) {
  return Buffer.from(serializeValue(value), 'utf8');
}

export function canonicalizeJSONString(value) {
  return serializeValue(value);
}

/**
 * Strict JSON parser rejecting duplicate object keys, trailing garbage,
 * invalid UTF-8, and non-finite numbers.
 */
export function parseStrictJSON(input) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  let pos = 0;

  function skipWS() {
    while (pos < text.length) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text[pos] !== '"') throw new Error(`json: expected '"' at offset ${pos}`);
    const start = pos;
    pos++;
    while (pos < text.length) {
      const ch = text.charCodeAt(pos);
      if (ch < 0x20) throw new Error(`json: unescaped control character at offset ${pos}`);
      if (ch === 0x5c) {
        pos++;
        if (pos >= text.length) throw new Error('json: unterminated escape');
        const esc = text[pos];
        if (esc === 'u') {
          if (pos + 4 >= text.length || !/^[0-9a-fA-F]{4}$/.test(text.slice(pos + 1, pos + 5))) {
            throw new Error(`json: invalid unicode escape at offset ${pos}`);
          }
          pos += 5;
        } else if ('"\\/bfnrt'.includes(esc)) {
          pos++;
        } else {
          throw new Error(`json: invalid escape \\${esc} at offset ${pos}`);
        }
      } else if (ch === 0x22) {
        pos++;
        return JSON.parse(text.slice(start, pos));
      } else {
        pos++;
      }
    }
    throw new Error('json: unterminated string');
  }

  function parseNumber() {
    const slice = text.slice(pos);
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(slice);
    if (!match) throw new Error(`json: invalid number at offset ${pos}`);
    pos += match[0].length;
    const n = Number(match[0]);
    if (!Number.isFinite(n)) throw new Error('json: non-finite number');
    return n;
  }

  function parseValue(depth) {
    if (depth > 64) throw new Error('json: nesting depth exceeded');
    skipWS();
    if (pos >= text.length) throw new Error('json: unexpected end of input');
    const ch = text[pos];
    if (ch === '{') {
      pos++;
      const obj = Object.create(null);
      const seen = new Set();
      skipWS();
      if (text[pos] === '}') {
        pos++;
        return Object.assign({}, obj);
      }
      while (true) {
        skipWS();
        const key = parseString();
        if (seen.has(key)) {
          throw new Error(`json: duplicate object key ${JSON.stringify(key)}`);
        }
        seen.add(key);
        skipWS();
        if (text[pos] !== ':') throw new Error(`json: expected ':' at offset ${pos}`);
        pos++;
        const val = parseValue(depth + 1);
        obj[key] = val;
        skipWS();
        if (text[pos] === ',') {
          pos++;
          continue;
        }
        if (text[pos] === '}') {
          pos++;
          return Object.assign({}, obj);
        }
        throw new Error(`json: expected ',' or '}' at offset ${pos}`);
      }
    }
    if (ch === '[') {
      pos++;
      const arr = [];
      skipWS();
      if (text[pos] === ']') {
        pos++;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWS();
        if (text[pos] === ',') {
          pos++;
          continue;
        }
        if (text[pos] === ']') {
          pos++;
          return arr;
        }
        throw new Error(`json: expected ',' or ']' at offset ${pos}`);
      }
    }
    if (ch === '"') return parseString();
    if (ch === 't' && text.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (ch === 'f' && text.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (ch === 'n' && text.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    return parseNumber();
  }

  const value = parseValue(0);
  skipWS();
  if (pos !== text.length) {
    throw new Error(`json: trailing characters at offset ${pos}`);
  }
  return value;
}

export function parseStrictJSONObject(input) {
  const value = parseStrictJSON(input);
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('json: expected top-level JSON object');
  }
  return value;
}
