/**
 * LockShield Core Deterministic Multi-Lockfile, SPDX Policy, Supply-Chain & CycloneDX 1.5 Engine
 * 100% Pure JavaScript (ES2022) — Zero external runtime dependencies, zero Node-only APIs.
 * Runs identically in Node.js >=20, GitHub Actions, MCP stdio servers, and air-gapped browsers (`connect-src 'none'`).
 */

export const LOCKSHIELD_VERSION = '1.0.0';

export const DEPLOYMENT_MODES = ['saas', 'binary', 'internal'];

// ---------------------------------------------------------------------------
// 1. Pure-JS Deterministic SHA-256 & Base64 Helpers (Browser + Node Isomorphic)
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Hex(inputStr) {
  const bytes = new TextEncoder().encode(String(inputStr ?? ''));
  const bitLen = bytes.length * 8;
  const totalLen = (((bytes.length + 9 + 63) >>> 6) << 6);
  const msg = new Uint8Array(totalLen);
  msg.set(bytes, 0);
  msg[bytes.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, '0'))
    .join('');
}

export function deterministicUuidFromSeed(seed) {
  const hex = sha256Hex(`lockshield-cdx-v1:${seed}`);
  const timeLow = hex.slice(0, 8);
  const timeMid = hex.slice(8, 12);
  const timeHiAndVer = '5' + hex.slice(13, 16);
  const variantNibble = ((parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80)
    .toString(16)
    .padStart(2, '0');
  const clockSeqLow = hex.slice(18, 20);
  const node = hex.slice(20, 32);
  return `${timeLow}-${timeMid}-${timeHiAndVer}-${variantNibble}${clockSeqLow}-${node}`;
}

export function base64ToHex(b64Str) {
  const clean = String(b64Str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
  if (!clean) return '';
  if (typeof atob === 'function') {
    try {
      const bin = atob(clean);
      let out = '';
      for (let i = 0; i < bin.length; i += 1) {
        out += bin.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return out;
    } catch {
      return '';
    }
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    if (ch === '=') break;
    const idx = alphabet.indexOf(ch);
    if (idx === -1) return '';
    buffer = (buffer << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// 2. SPDX License Catalog, Policy Matrix & Boolean Expression Evaluator
// ---------------------------------------------------------------------------

/**
 * Policy Matrix per Deployment Mode:
 * - SAFE (rank 0): Permissive or unrestricted in target mode
 * - CONDITIONAL (rank 1): Weak/file-level copyleft or notice obligation
 * - REVIEW (rank 2): Unresolved/unknown license or context-sensitive copyleft (e.g. backend-only GPL in SaaS)
 * - RESTRICTED (rank 3): Deal-killing blocker in target mode (e.g. AGPL/SSPL/BUSL/FSL/Commons-Clause in SaaS; GPL/AGPL in Binary; CC-BY-NC in all commercial modes)
 */
const VERDICT_RANK = {
  SAFE: 0,
  CONDITIONAL: 1,
  REVIEW: 2,
  RESTRICTED: 3,
};

const PERMISSIVE_LICENSES = new Set([
  'MIT',
  'MIT-0',
  'APACHE-2.0',
  'BSD-2-CLAUSE',
  'BSD-3-CLAUSE',
  'BSD-3-CLAUSE-CLEAR',
  '0BSD',
  'ISC',
  'UNLICENSE',
  'CC0-1.0',
  'CC-BY-4.0',
  'CC-BY-3.0',
  'ZLIB',
  'BSL-1.0', // Boost Software License 1.0 (permissive! Distinct from BUSL-1.1 Business Source License)
  'BLUEOAK-1.0.0',
  'PYTHON-2.0',
  'PSF-2.0',
  'ARTISTIC-2.0',
  'UNICODE-DFS-2016',
  'UNICODE-3.0',
  'WTFPL',
  'POSTGRESQL',
  'NCSA',
  'X11',
]);

const WEAK_COPYLEFT_LICENSES = new Set([
  'LGPL-2.0',
  'LGPL-2.0-ONLY',
  'LGPL-2.0-OR-LATER',
  'LGPL-2.1',
  'LGPL-2.1-ONLY',
  'LGPL-2.1-OR-LATER',
  'LGPL-3.0',
  'LGPL-3.0-ONLY',
  'LGPL-3.0-OR-LATER',
  'MPL-2.0',
  'MPL-1.1',
  'EPL-1.0',
  'EPL-2.0',
  'CDDL-1.0',
  'CDDL-1.1',
  'CPL-1.0',
  'APSL-2.0',
]);

const STRONG_BINARY_COPYLEFT_LICENSES = new Set([
  'GPL-2.0',
  'GPL-2.0-ONLY',
  'GPL-2.0-OR-LATER',
  'GPL-3.0',
  'GPL-3.0-ONLY',
  'GPL-3.0-OR-LATER',
]);

const NETWORK_COPYLEFT_LICENSES = new Set([
  'AGPL-1.0',
  'AGPL-1.0-ONLY',
  'AGPL-1.0-OR-LATER',
  'AGPL-3.0',
  'AGPL-3.0-ONLY',
  'AGPL-3.0-OR-LATER',
  'OSL-3.0',
  'EUPL-1.1',
  'EUPL-1.2',
  'CPAL-1.0',
]);

const SOURCE_AVAILABLE_SAAS_BLOCKERS = new Set([
  'SSPL-1.0',
  'BUSL-1.1',
  'BSL-1.1',
  'FSL-1.0',
  'FSL-1.1',
  'FSL-1.1-MIT',
  'FSL-1.1-APACHE-2.0',
  'FSL-1.1-ALV2',
  'ELV2',
  'ELASTIC-2.0',
  'RSALV2',
  'COMMONS-CLAUSE',
  'POLYFORM-NONCOMMERCIAL-1.0.0',
  'POLYFORM-SMALL-BUSINESS-1.0.0',
  'POLYFORM-SHIELD-1.0.0',
]);

const NON_COMMERCIAL_OR_PROPRIETARY = new Set([
  'CC-BY-NC',
  'CC-BY-NC-2.0',
  'CC-BY-NC-3.0',
  'CC-BY-NC-4.0',
  'CC-BY-NC-SA',
  'CC-BY-NC-SA-3.0',
  'CC-BY-NC-SA-4.0',
  'CC-BY-NC-ND',
  'CC-BY-NC-ND-4.0',
  'UNLICENSED',
  'PROPRIETARY',
  'COMMERCIAL',
  'ALL-RIGHTS-RESERVED',
  'SEE-LICENSE',
]);

const CANONICAL_SPDX_CASE = {
  'MIT': 'MIT',
  'MIT-0': 'MIT-0',
  'APACHE-2.0': 'Apache-2.0',
  'APACHE2': 'Apache-2.0',
  'APACHE-2': 'Apache-2.0',
  'BSD-2-CLAUSE': 'BSD-2-Clause',
  'BSD-3-CLAUSE': 'BSD-3-Clause',
  '0BSD': '0BSD',
  'ISC': 'ISC',
  'UNLICENSE': 'Unlicense',
  'CC0-1.0': 'CC0-1.0',
  'CC-BY-4.0': 'CC-BY-4.0',
  'ZLIB': 'Zlib',
  'BSL-1.0': 'BSL-1.0',
  'BLUEOAK-1.0.0': 'BlueOak-1.0.0',
  'PYTHON-2.0': 'Python-2.0',
  'ARTISTIC-2.0': 'Artistic-2.0',
  'WTFPL': 'WTFPL',
  'LGPL-2.1': 'LGPL-2.1-only',
  'LGPL-2.1-ONLY': 'LGPL-2.1-only',
  'LGPL-2.1-OR-LATER': 'LGPL-2.1-or-later',
  'LGPL-3.0': 'LGPL-3.0-only',
  'LGPL-3.0-ONLY': 'LGPL-3.0-only',
  'LGPL-3.0-OR-LATER': 'LGPL-3.0-or-later',
  'MPL-2.0': 'MPL-2.0',
  'EPL-1.0': 'EPL-1.0',
  'EPL-2.0': 'EPL-2.0',
  'CDDL-1.0': 'CDDL-1.0',
  'CDDL-1.1': 'CDDL-1.1',
  'GPL-2.0': 'GPL-2.0-only',
  'GPL-2.0-ONLY': 'GPL-2.0-only',
  'GPL-2.0-OR-LATER': 'GPL-2.0-or-later',
  'GPL-3.0': 'GPL-3.0-only',
  'GPL-3.0-ONLY': 'GPL-3.0-only',
  'GPL-3.0-OR-LATER': 'GPL-3.0-or-later',
  'AGPL-3.0': 'AGPL-3.0-only',
  'AGPL-3.0-ONLY': 'AGPL-3.0-only',
  'AGPL-3.0-OR-LATER': 'AGPL-3.0-or-later',
  'OSL-3.0': 'OSL-3.0',
  'EUPL-1.2': 'EUPL-1.2',
  'CPAL-1.0': 'CPAL-1.0',
  'SSPL-1.0': 'SSPL-1.0',
  'BUSL-1.1': 'BUSL-1.1',
  'FSL-1.1-MIT': 'FSL-1.1-MIT',
  'FSL-1.1-APACHE-2.0': 'FSL-1.1-Apache-2.0',
  'CC-BY-NC-4.0': 'CC-BY-NC-4.0',
  'CC-BY-NC-SA-4.0': 'CC-BY-NC-SA-4.0',
};

const RELAXING_EXCEPTIONS = new Set([
  'CLASSPATH-EXCEPTION-2.0',
  'GCC-EXCEPTION-3.1',
  'AUTOCONF-EXCEPTION-3.0',
  'BISON-EXCEPTION-2.2',
  'FONT-EXCEPTION-2.0',
  'LLVM-EXCEPTION',
  'UNIVERSAL-FOSS-EXCEPTION-1.0',
]);

const RESTRICTING_EXCEPTIONS = new Set([
  'COMMONS-CLAUSE',
  'COMMONS-CLAUSE-1.0',
]);

/**
 * Curated Known License Intelligence for ecosystems whose lockfiles sometimes omit licenses
 * (e.g. Cargo.lock or bare pnpm-lock.yaml). Always tagged `licenseSource: "known-intelligence"`.
 */
export const KNOWN_PACKAGE_LICENSES = {
  // Known Copyleft / Source-Available / Rug-Pull Risk Packages
  'npm:minio-agpl-server': 'AGPL-3.0-only',
  'npm:@grafana/ui': 'Apache-2.0',
  'npm:ghostscript-wasm': 'AGPL-3.0-only',
  'npm:mupdf': 'AGPL-3.0-only',
  'npm:itext7': 'AGPL-3.0-only',
  'npm:highcharts': 'Proprietary',
  'npm:redis-Json': 'RSALv2',
  'pypi:minio-enterprise': 'AGPL-3.0-only',
  'pypi:pymupdf': 'AGPL-3.0-only',
  'pypi:fitz': 'AGPL-3.0-only',
  'pypi:mysqlclient': 'GPL-2.0-only',
  'pypi:pyqt5': 'GPL-3.0-only',
  'pypi:pyqt6': 'GPL-3.0-only',
  'pypi:chardet': 'LGPL-2.1-only',
  'pypi:psycopg2': 'LGPL-3.0-only',
  'cargo:agpl-crate': 'AGPL-3.0-only',
  'cargo:tikv-jemallocator': 'MIT OR Apache-2.0',
  // Common Ecosystem Permissive Staples
  'npm:lodash': 'MIT',
  'npm:express': 'MIT',
  'npm:react': 'MIT',
  'npm:react-dom': 'MIT',
  'npm:axios': 'MIT',
  'npm:chalk': 'MIT',
  'npm:commander': 'MIT',
  'npm:typescript': 'Apache-2.0',
  'npm:zod': 'MIT',
  'npm:uuid': 'MIT',
  'npm:semver': 'ISC',
  'pypi:requests': 'Apache-2.0',
  'pypi:urllib3': 'MIT',
  'pypi:pydantic': 'MIT',
  'pypi:fastapi': 'MIT',
  'pypi:flask': 'BSD-3-Clause',
  'pypi:click': 'BSD-3-Clause',
  'pypi:certifi': 'MPL-2.0',
  'cargo:tokio': 'MIT',
  'cargo:serde': 'MIT OR Apache-2.0',
  'cargo:serde_json': 'MIT OR Apache-2.0',
  'cargo:reqwest': 'MIT OR Apache-2.0',
  'cargo:clap': 'MIT OR Apache-2.0',
  'cargo:anyhow': 'MIT OR Apache-2.0',
  'cargo:thiserror': 'MIT OR Apache-2.0',
  'cargo:tracing': 'MIT',
  'cargo:syn': 'MIT OR Apache-2.0',
  'cargo:quote': 'MIT OR Apache-2.0',
  'cargo:proc-macro2': 'MIT OR Apache-2.0',
};

function normalizeSingleToken(raw) {
  let s = String(raw || '').trim();
  if (!s) return '';
  // Normalize common prose license aliases
  s = s
    .replace(/^Apache\s+License,?\s*Version\s*2\.0$/i, 'Apache-2.0')
    .replace(/^Apache\s+2\.0$/i, 'Apache-2.0')
    .replace(/^Boost\s+Software\s+License\s*-?\s*Version\s*1\.0$/i, 'BSL-1.0')
    .replace(/^Business\s+Source\s+License\s*1\.1$/i, 'BUSL-1.1')
    .replace(/^Server\s+Side\s+Public\s+License(?:\s*v?1(?:\.0)?)?$/i, 'SSPL-1.0')
    .replace(/^Commons\s+Clause$/i, 'Commons-Clause')
    .replace(/^Elastic\s+License\s*2\.0$/i, 'ELv2')
    .replace(/^GNU\s+Affero\s+General\s+Public\s+License\s*v?3(?:\.0)?$/i, 'AGPL-3.0-only')
    .replace(/^GNU\s+General\s+Public\s+License\s*v?3(?:\.0)?$/i, 'GPL-3.0-only')
    .replace(/^GNU\s+General\s+Public\s+License\s*v?2(?:\.0)?$/i, 'GPL-2.0-only')
    .replace(/^GNU\s+Lesser\s+General\s+Public\s+License\s*v?3(?:\.0)?$/i, 'LGPL-3.0-only')
    .replace(/^GNU\s+Lesser\s+General\s+Public\s+License\s*v?2\.1$/i, 'LGPL-2.1-only')
    .replace(/^Mozilla\s+Public\s+License\s*2\.0$/i, 'MPL-2.0')
    .replace(/^MIT\s+License$/i, 'MIT')
    .replace(/^BSD\s+3-Clause(?:\s+License)?$/i, 'BSD-3-Clause')
    .replace(/^BSD\s+2-Clause(?:\s+License)?$/i, 'BSD-2-Clause')
    .replace(/^SEE\s+LICENSE\s+IN\s+.+$/i, 'SEE-LICENSE');

  // Legacy SPDX trailing '+' operator -> '-or-later'
  if (/^(AGPL|GPL|LGPL)-\d+\.\d+\+$/i.test(s)) {
    s = s.slice(0, -1) + '-or-later';
  }
  const upper = s.toUpperCase();
  return CANONICAL_SPDX_CASE[upper] || s;
}

function preprocessSpdxExpression(rawExpr) {
  let s = String(rawExpr || '').trim();
  if (!s) return '';
  // Normalize "Commons Clause" two-word suffix before tokenizing
  s = s.replace(/\bCommons\s+Clause\b/gi, 'Commons-Clause');
  s = s.replace(/\bBusiness\s+Source\s+License\s*1\.1\b/gi, 'BUSL-1.1');
  s = s.replace(/\bBoost\s+Software\s+License\s*1\.0\b/gi, 'BSL-1.0');
  s = s.replace(/\bServer\s+Side\s+Public\s+License\b/gi, 'SSPL-1.0');
  s = s.replace(/^SEE\s+LICENSE\s+IN\s+.+$/i, 'SEE-LICENSE');
  // Legacy slash dual-license e.g. "MIT/Apache-2.0" or "MIT / Apache-2.0"
  if (!/\b(OR|AND|WITH)\b/i.test(s) && /^[A-Za-z0-9.+-]+\s*\/\s*[A-Za-z0-9.+-]+$/.test(s)) {
    s = s.replace(/\s*\/\s*/g, ' OR ');
  }
  return s;
}

function tokenizeSpdx(expr) {
  const pre = preprocessSpdxExpression(expr);
  if (!pre) return [];
  const tokens = [];
  let i = 0;
  while (i < pre.length) {
    const ch = pre[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN', value: '(' });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN', value: ')' });
      i += 1;
      continue;
    }
    let j = i;
    while (j < pre.length && !/\s/.test(pre[j]) && pre[j] !== '(' && pre[j] !== ')') {
      j += 1;
    }
    const word = pre.slice(i, j).replace(/^[,;]+|[,;]+$/g, '');
    i = j;
    if (!word) continue;
    const upper = word.toUpperCase();
    if (upper === 'OR' || upper === 'AND' || upper === 'WITH') {
      tokens.push({ type: upper, value: upper });
    } else {
      tokens.push({ type: 'ID', value: word });
    }
  }
  return tokens;
}

export function parseSpdxAst(rawExpr) {
  const tokens = tokenizeSpdx(rawExpr);
  if (tokens.length === 0) return { type: 'UNKNOWN', license: 'UNKNOWN' };
  let pos = 0;

  function peek() {
    return tokens[pos] || null;
  }

  function consume() {
    const t = tokens[pos];
    pos += 1;
    return t;
  }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === 'OR') {
      consume();
      const right = parseAnd();
      left = { type: 'OR', left, right };
    }
    return left;
  }

  function parseAnd() {
    let left = parseWith();
    while (peek()?.type === 'AND') {
      consume();
      const right = parseWith();
      left = { type: 'AND', left, right };
    }
    return left;
  }

  function parseWith() {
    const base = parsePrimary();
    if (peek()?.type === 'WITH') {
      consume();
      const excTok = peek();
      if (excTok && excTok.type === 'ID') {
        consume();
        return {
          type: 'WITH',
          license: base.type === 'LICENSE' ? base.license : String(rawExpr),
          exception: excTok.value,
        };
      }
    }
    return base;
  }

  function parsePrimary() {
    const t = peek();
    if (!t) return { type: 'UNKNOWN', license: 'UNKNOWN' };
    if (t.type === 'LPAREN') {
      consume();
      const inner = parseOr();
      if (peek()?.type === 'RPAREN') consume();
      return inner;
    }
    if (t.type === 'ID') {
      consume();
      // Coalesce adjacent non-operator words (e.g. "Apache License 2.0" unparenthesized)
      const words = [t.value];
      while (peek()?.type === 'ID') {
        words.push(consume().value);
      }
      return { type: 'LICENSE', license: normalizeSingleToken(words.join(' ')) };
    }
    consume();
    return { type: 'UNKNOWN', license: normalizeSingleToken(rawExpr) || 'UNKNOWN' };
  }

  const ast = parseOr();
  // If trailing tokens remain (malformed parens), treat remaining via implicit AND to fail safe
  while (pos < tokens.length) {
    const rem = parseOr();
    return { type: 'AND', left: ast, right: rem };
  }
  return ast;
}

function classifySingleLicense(rawLic, mode, exception = null) {
  const canonical = normalizeSingleToken(rawLic);
  const upper = canonical.toUpperCase();
  const excUpper = exception ? String(exception).toUpperCase() : null;

  if (!upper || upper === 'UNKNOWN' || upper === 'NONE' || upper === 'NOASSERTION') {
    return {
      verdict: 'REVIEW',
      category: 'UNKNOWN',
      severity: 'MEDIUM',
      selectedLicense: 'NOASSERTION',
      reasonEn: 'Missing or undeclared SPDX license identifier requires legal provenance check.',
      reasonZh: '锁文件未声明明确的 SPDX 开源许可证标识，需补充核查授权来源。',
    };
  }

  if (excUpper && RESTRICTING_EXCEPTIONS.has(excUpper)) {
    return {
      verdict: 'RESTRICTED',
      category: 'SOURCE_AVAILABLE_SAAS_BLOCKER',
      severity: 'CRITICAL',
      selectedLicense: `${canonical} WITH ${exception}`,
      reasonEn: `${canonical} WITH ${exception} explicitly revokes commercial selling and hosted SaaS usage rights.`,
      reasonZh: `${canonical} 附加 ${exception} 条款，明确禁止商业售卖与托管 SaaS 商业服务。`,
    };
  }

  if (NON_COMMERCIAL_OR_PROPRIETARY.has(upper) || upper.includes('CC-BY-NC') || upper.includes('NONCOMMERCIAL')) {
    return {
      verdict: 'RESTRICTED',
      category: 'NON_COMMERCIAL_PROPRIETARY',
      severity: 'CRITICAL',
      selectedLicense: canonical,
      reasonEn: `${canonical} prohibits commercial use across SaaS, on-premise binary, and internal business operations.`,
      reasonZh: `${canonical} 禁止任何商业用途（涵盖商业 SaaS、商业客户端分发及企业内部商用）。`,
    };
  }

  if (SOURCE_AVAILABLE_SAAS_BLOCKERS.has(upper) || upper.startsWith('BUSL-') || upper.startsWith('SSPL-') || upper.startsWith('FSL-')) {
    if (mode === 'internal' && (upper.startsWith('FSL-') || upper === 'ELV2' || upper === 'ELASTIC-2.0')) {
      return {
        verdict: 'CONDITIONAL',
        category: 'SOURCE_AVAILABLE_INTERNAL_OK',
        severity: 'LOW',
        selectedLicense: canonical,
        reasonEn: `${canonical} permits non-competing internal use, but strictly blocks competing hosted SaaS or managed service offerings.`,
        reasonZh: `${canonical} 允许非竞争性内部工具自用，但严禁对外提供竞争性托管 SaaS 服务。`,
      };
    }
    return {
      verdict: 'RESTRICTED',
      category: 'SOURCE_AVAILABLE_SAAS_BLOCKER',
      severity: 'CRITICAL',
      selectedLicense: canonical,
      reasonEn: `${canonical} is a source-available license (not OSI open source) that blocks commercial SaaS production hosting and proprietary redistribution.`,
      reasonZh: `${canonical} 属于源码可见但受限许可（非 OSI 开源），严禁用于商业 SaaS 托管服务或闭源商业分发。`,
    };
  }

  if (NETWORK_COPYLEFT_LICENSES.has(upper) || upper.startsWith('AGPL-')) {
    if (mode === 'internal') {
      return {
        verdict: 'CONDITIONAL',
        category: 'NETWORK_COPYLEFT',
        severity: 'LOW',
        selectedLicense: canonical,
        reasonEn: `${canonical} is permitted for strictly internal employee-only tools with zero external network users.`,
        reasonZh: `${canonical} 仅限纯企业内部员工工具使用（严禁向外部客户开放网络访问或分发二进制）。`,
      };
    }
    return {
      verdict: 'RESTRICTED',
      category: 'NETWORK_COPYLEFT',
      severity: 'CRITICAL',
      selectedLicense: canonical,
      reasonEn: `${canonical} triggers Section 13 network copyleft — interacting over a network in SaaS or shipping binaries mandates complete source disclosure.`,
      reasonZh: `${canonical} 含网络传染性条款（如 AGPL 第 13 条）：只要通过网络对外提供 SaaS 服务或分发安装包，即触发整套源码开源义务。`,
    };
  }

  if (STRONG_BINARY_COPYLEFT_LICENSES.has(upper) || upper.startsWith('GPL-')) {
    if (excUpper && RELAXING_EXCEPTIONS.has(excUpper)) {
      return {
        verdict: mode === 'binary' ? 'CONDITIONAL' : 'SAFE',
        category: 'WEAK_COPYLEFT_WITH_EXCEPTION',
        severity: mode === 'binary' ? 'LOW' : 'INFO',
        selectedLicense: `${canonical} WITH ${exception}`,
        reasonEn: `${canonical} WITH ${exception} grants linking exception without infecting proprietary application code.`,
        reasonZh: `${canonical} 附带 ${exception} 链接例外条款，按规范链接不会传染专有业务代码。`,
      };
    }
    if (mode === 'binary') {
      return {
        verdict: 'RESTRICTED',
        category: 'STRONG_COPYLEFT',
        severity: 'CRITICAL',
        selectedLicense: canonical,
        reasonEn: `${canonical} strong copyleft blocks proprietary binary, mobile app, SDK, or on-premise appliance distribution without opening full source code.`,
        reasonZh: `${canonical} 强传染性协议禁止闭源客户端、SDK 或私有化部署包分发（分发即须开放衍生源码）。`,
      };
    }
    if (mode === 'saas') {
      return {
        verdict: 'REVIEW',
        category: 'STRONG_COPYLEFT',
        severity: 'MEDIUM',
        selectedLicense: canonical,
        reasonEn: `${canonical} has no backend network clause, BUT blocks proprietary frontend JS/WASM bundles sent to user browsers. Verify backend-only isolation.`,
        reasonZh: `${canonical} 纯后端运行不触发网络传染，但若被打包进前端浏览器 JS/WASM 下发给用户则会触发传染，需核实前后端物理隔离。`,
      };
    }
    return {
      verdict: 'SAFE',
      category: 'STRONG_COPYLEFT',
      severity: 'INFO',
      selectedLicense: canonical,
      reasonEn: `${canonical} is safe for strictly internal non-distributed tooling.`,
      reasonZh: `${canonical} 用于纯内部不对外分发的工具时无开源传染风险。`,
    };
  }

  if (WEAK_COPYLEFT_LICENSES.has(upper) || upper.startsWith('LGPL-') || upper.startsWith('MPL-')) {
    if (mode === 'binary') {
      return {
        verdict: 'CONDITIONAL',
        category: 'WEAK_COPYLEFT',
        severity: 'MEDIUM',
        selectedLicense: canonical,
        reasonEn: `${canonical} weak/file-level copyleft permits proprietary binaries provided license notices are kept (and LGPL is dynamically linked, or modified MPL files remain open).`,
        reasonZh: `${canonical} 弱传染/文件级协议允许商业分发，但须保留版权声明（LGPL 需动态链接，MPL 修改过的原文件需保持开源）。`,
      };
    }
    return {
      verdict: 'SAFE',
      category: 'WEAK_COPYLEFT',
      severity: 'INFO',
      selectedLicense: canonical,
      reasonEn: `${canonical} weak copyleft is safe for ${mode === 'saas' ? 'commercial SaaS' : 'internal tooling'} without proprietary source disclosure.`,
      reasonZh: `${canonical} 弱传染协议可安全用于${mode === 'saas' ? '商业 SaaS 服务' : '内部工具'}，不传染私有业务源码。`,
    };
  }

  if (PERMISSIVE_LICENSES.has(upper)) {
    return {
      verdict: 'SAFE',
      category: 'PERMISSIVE',
      severity: 'INFO',
      selectedLicense: canonical,
      reasonEn: `${canonical} is an OSI/FSF permissive license safe for commercial SaaS, proprietary binary distribution, and M&A due diligence.`,
      reasonZh: `${canonical} 为宽松开源许可证，商业 SaaS、闭源客户端分发及融资并购尽调均可安全放行。`,
    };
  }

  return {
    verdict: 'REVIEW',
    category: 'CUSTOM_OR_UNRECOGNIZED',
    severity: 'MEDIUM',
    selectedLicense: canonical,
    reasonEn: `Unrecognized or custom SPDX license token "${canonical}" requires manual legal review.`,
    reasonZh: `未识别或自定义许可证标识「${canonical}」，建议人工复核商业授权条款。`,
  };
}

export function evaluateSpdxPolicy(rawExpression, deploymentMode = 'saas') {
  const mode = DEPLOYMENT_MODES.includes(deploymentMode) ? deploymentMode : 'saas';
  const trimmed = String(rawExpression || '').trim();
  if (!trimmed) {
    const res = classifySingleLicense('UNKNOWN', mode);
    return { ...res, rawExpression: '', isCompound: false };
  }

  const ast = parseSpdxAst(trimmed);
  const isCompound = ast.type === 'OR' || ast.type === 'AND' || ast.type === 'WITH';

  function evalNode(node) {
    if (!node || node.type === 'UNKNOWN') {
      return classifySingleLicense('UNKNOWN', mode);
    }
    if (node.type === 'LICENSE') {
      return classifySingleLicense(node.license, mode);
    }
    if (node.type === 'WITH') {
      return classifySingleLicense(node.license, mode, node.exception);
    }
    if (node.type === 'OR') {
      const leftRes = evalNode(node.left);
      const rightRes = evalNode(node.right);
      // Dual/multi license OR: licensee may elect the least restrictive branch!
      const chosen = VERDICT_RANK[leftRes.verdict] <= VERDICT_RANK[rightRes.verdict] ? leftRes : rightRes;
      return {
        ...chosen,
        reasonEn: `Dual-licensed (${trimmed}) — compliant by electing "${chosen.selectedLicense}". ${chosen.reasonEn}`,
        reasonZh: `多许可任选（${trimmed}）——可合法选用最宽松分支「${chosen.selectedLicense}」。${chosen.reasonZh}`,
      };
    }
    if (node.type === 'AND') {
      const leftRes = evalNode(node.left);
      const rightRes = evalNode(node.right);
      // Conjunctive AND: licensee must satisfy BOTH licenses simultaneously (most restrictive governs)
      const worst = VERDICT_RANK[leftRes.verdict] >= VERDICT_RANK[rightRes.verdict] ? leftRes : rightRes;
      return {
        ...worst,
        selectedLicense: `${leftRes.selectedLicense} AND ${rightRes.selectedLicense}`,
        reasonEn: `Conjunctive license (${trimmed}) — all obligations apply simultaneously; governed by "${worst.selectedLicense}". ${worst.reasonEn}`,
        reasonZh: `双重叠加许可（${trimmed}）——必须同时满足全部条款，受最严格项「${worst.selectedLicense}」约束。${worst.reasonZh}`,
      };
    }
    return classifySingleLicense(trimmed, mode);
  }

  const result = evalNode(ast);
  return {
    ...result,
    rawExpression: trimmed,
    isCompound,
  };
}

// ---------------------------------------------------------------------------
// 3. Curated Ecosystem Top Packages & Damerau-Levenshtein Typosquat Detector
// ---------------------------------------------------------------------------

export const TOP_ECOSYSTEM_PACKAGES = {
  npm: [
    'lodash', 'express', 'react', 'react-dom', 'next', 'axios', 'chalk', 'commander',
    'typescript', 'webpack', 'vite', 'eslint', 'prettier', 'dotenv', 'zod', 'uuid',
    'moment', 'dayjs', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'mongoose', 'prisma',
    'stripe', 'openai', 'anthropic', 'fastify', 'rxjs', 'three', 'tailwindcss',
    'playwright', 'vitest', 'puppeteer', 'cheerio', 'immer', 'zustand', 'redux',
    'graphql', 'apollo-server', 'socket.io', 'nodemailer', 'winston', 'pino',
    'cross-env', 'rimraf', 'nodemon', 'semver', 'minimist', 'yargs'
  ],
  pypi: [
    'requests', 'urllib3', 'pydantic', 'fastapi', 'flask', 'django', 'numpy', 'pandas',
    'scipy', 'torch', 'boto3', 'botocore', 'cryptography', 'pyyaml', 'click', 'rich',
    'httpx', 'aiohttp', 'sqlalchemy', 'celery', 'pytest', 'black', 'openai', 'anthropic',
    'pillow', 'matplotlib', 'scikit-learn', 'jinja2', 'certifi', 'beautifulsoup4',
    'lxml', 'gunicorn', 'uvicorn', 'alembic', 'redis', 'psycopg2', 'paramiko'
  ],
  cargo: [
    'tokio', 'serde', 'serde_json', 'reqwest', 'clap', 'anyhow', 'thiserror', 'tracing',
    'axum', 'hyper', 'regex', 'chrono', 'quote', 'proc-macro2', 'futures', 'tonic',
    'prost', 'rustls', 'bytes', 'itertools', 'env_logger', ' parking_lot'.trim(),
    'once_cell', 'crossbeam', 'rayon', 'base64', 'rand_core', 'nom', 'tower'
  ],
};

const KNOWN_LEGITIMATE_NEIGHBORS = new Set([
  'npm:bcrypt', 'npm:bcryptjs',
  'npm:lodash', 'npm:lodash-es',
  'npm:moment', 'npm:dayjs',
  'npm:react', 'npm:preact',
  'npm:chalk', 'npm:check',
  'npm:vite', 'npm:vitest',
  'npm:pino', 'npm:sinon',
  'npm:immer', 'npm:hammer',
  'pypi:boto3', 'pypi:boto',
  'pypi:redis', 'pypi:aredis',
  'pypi:torch', 'pypi:torchvision',
  'pypi:pytest', 'pypi:pytext',
  'cargo:tokio', 'cargo:tonic',
  'cargo:hyper', 'cargo:viper',
  'cargo:serde', 'cargo:serde_json',
]);

/**
 * Optimal String Alignment / Damerau-Levenshtein distance (insert, delete, substitute, or adjacent swap).
 */
export function damerauLevenshtein(a, b) {
  const s = String(a);
  const t = String(b);
  if (s === t) return 0;
  const m = s.length;
  const n = t.length;
  if (Math.abs(m - n) > 2) return Math.abs(m - n);
  if (m === 0) return n;
  if (n === 0) return m;

  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;

  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      let best = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        best = Math.min(best, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = best;
    }
  }
  return dp[m][n];
}

export function detectTyposquat(pkgName, ecosystem = 'npm') {
  const raw = String(pkgName || '').trim();
  if (!raw) return null;
  const eco = String(ecosystem || 'npm').toLowerCase();
  const candidates = TOP_ECOSYSTEM_PACKAGES[eco] || TOP_ECOSYSTEM_PACKAGES.npm;
  const candidateSet = new Set(candidates.map((c) => c.toLowerCase()));

  // Strip @scope/ for bare name check only when unscoped; scoped packages from official orgs shouldn't false-positive bare names
  if (raw.startsWith('@')) return null;

  const lower = raw.toLowerCase();
  if (candidateSet.has(lower)) return null;
  if (KNOWN_LEGITIMATE_NEIGHBORS.has(`${eco}:${lower}`)) return null;
  if (lower.length < 5) return null;

  for (const target of candidates) {
    const tLower = target.toLowerCase();
    if (tLower.length < 5) continue;
    if (lower === tLower) continue;
    // PEP 503: PyPI treats '-', '_', and '.' runs as identical canonical package names
    if (eco === 'pypi' && lower.replace(/[-_.]+/g, '-') === tLower.replace(/[-_.]+/g, '-')) {
      continue;
    }

    const dist = damerauLevenshtein(lower, tLower);
    if (dist === 1) {
      const isTransposition =
        lower.length === tLower.length &&
        lower.split('').sort().join('') === tLower.split('').sort().join('');
      return {
        targetPackage: target,
        distance: 1,
        technique: isTransposition ? 'adjacent-char-swap' : 'edit-distance-1',
      };
    }

    // Delimiter stripping / substitution confusion (e.g. `crossenv` vs `cross-env` or `react_dom` vs `react-dom`)
    const normA = lower.replace(/[-_.]/g, '');
    const normB = tLower.replace(/[-_.]/g, '');
    if (normA === normB && lower !== tLower) {
      // Note: PyPI normalizes '_' and '-' equivalently per PEP 503, so skip hyphen/underscore equivalence in PyPI
      if (eco === 'pypi' && lower.replace(/_/g, '-') === tLower.replace(/_/g, '-')) {
        continue;
      }
      return {
        targetPackage: target,
        distance: 1,
        technique: 'delimiter-confusion',
      };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 4. Multi-Lockfile Deterministic Parsers (Zero External Dependencies)
// ---------------------------------------------------------------------------

export function detectLockfileFormat(content, filenameHint = '') {
  const hint = String(filenameHint || '').toLowerCase();
  const trimmed = String(content || '').trim();

  if (hint.endsWith('package-lock.json') || hint.endsWith('npm-shrinkwrap.json')) return 'npm-package-lock';
  if (hint.endsWith('pnpm-lock.yaml') || hint.endsWith('pnpm-lock.yml')) return 'pnpm-lock';
  if (hint.endsWith('cargo.lock')) return 'cargo-lock';
  if (hint.endsWith('uv.lock')) return 'uv-lock';
  if (hint.endsWith('poetry.lock')) return 'poetry-lock';

  if (trimmed.startsWith('{')) {
    return 'npm-package-lock';
  }
  if (/^lockfileVersion\s*:/m.test(trimmed)) {
    return 'pnpm-lock';
  }
  if (/\[\[package\]\]/.test(trimmed)) {
    if (
      /crates\.io-index/.test(trimmed) ||
      /^# This file is automatically @generated by Cargo/m.test(trimmed) ||
      /source\s*=\s*"registry\+/.test(trimmed)
    ) {
      return 'cargo-lock';
    }
    if (/^\s*sdist\s*=\s*\{/m.test(trimmed) || /^\s*wheels\s*=\s*\[/m.test(trimmed) || /pypi\.org\/simple/.test(trimmed)) {
      return 'uv-lock';
    }
    return 'poetry-lock';
  }
  throw new Error('Unrecognized lockfile format. Supported formats: package-lock.json (v1/v2/v3), pnpm-lock.yaml, Cargo.lock, poetry.lock, and uv.lock.');
}

function normalizeLicenseField(licVal) {
  if (!licVal) return '';
  if (typeof licVal === 'string') return licVal.trim();
  if (Array.isArray(licVal)) {
    const parts = licVal
      .map((item) => (typeof item === 'string' ? item.trim() : item?.type ? String(item.type).trim() : ''))
      .filter(Boolean);
    return parts.length > 1 ? `(${parts.join(' OR ')})` : (parts[0] || '');
  }
  if (typeof licVal === 'object' && licVal.type) {
    return String(licVal.type).trim();
  }
  return '';
}

function extractNpmNameFromPackagePath(pkgPath, entryObj) {
  if (entryObj && typeof entryObj.name === 'string' && entryObj.name.trim()) {
    return entryObj.name.trim();
  }
  const clean = String(pkgPath || '').replace(/\\/g, '/');
  const idx = clean.lastIndexOf('node_modules/');
  if (idx !== -1) {
    return clean.slice(idx + 'node_modules/'.length);
  }
  return clean;
}

function parseNpmPackageLock(rawText) {
  let json;
  try {
    json = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid package-lock.json JSON syntax: ${err.message}`);
  }

  const lockfileVersion = Number(json.lockfileVersion || 1);
  const rootMeta = (json.packages && json.packages['']) || {};
  const rootName = json.name || rootMeta.name || 'application-root';
  const rootVersion = json.version || rootMeta.version || '0.0.0';
  const rootLicense = normalizeLicenseField(rootMeta.license || json.license);

  const packages = [];
  const seen = new Set();

  if (json.packages && typeof json.packages === 'object') {
    for (const [pkgPath, info] of Object.entries(json.packages)) {
      if (pkgPath === '' || !info || typeof info !== 'object') continue;
      if (info.link === true) continue;
      const name = extractNpmNameFromPackagePath(pkgPath, info);
      const version = String(info.version || '0.0.0');
      const dedupeKey = `${name}@${version}::${pkgPath}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const scriptsObj = info.scripts && typeof info.scripts === 'object' ? info.scripts : {};
      const lifecycleHooks = ['preinstall', 'install', 'postinstall'].filter(
        (k) => typeof scriptsObj[k] === 'string' && scriptsObj[k].trim().length > 0
      );
      const hasInstallScript = Boolean(info.hasInstallScript === true || lifecycleHooks.length > 0);
      const directDepth = (pkgPath.match(/node_modules\//g) || []).length;

      packages.push({
        ecosystem: 'npm',
        name,
        version,
        license: normalizeLicenseField(info.license || info.licenses),
        resolved: typeof info.resolved === 'string' ? info.resolved : '',
        integrity: typeof info.integrity === 'string' ? info.integrity : '',
        dev: Boolean(info.dev || info.devOptional),
        optional: Boolean(info.optional),
        direct: directDepth <= 1,
        hasInstallScript,
        lifecycleHooks,
        locationPath: pkgPath,
      });
    }
  } else if (json.dependencies && typeof json.dependencies === 'object') {
    // Legacy lockfileVersion 1 recursive walk
    const walkV1 = (depsMap, depth, parentPath) => {
      for (const [depName, info] of Object.entries(depsMap)) {
        if (!info || typeof info !== 'object') continue;
        const version = String(info.version || '0.0.0');
        const loc = parentPath ? `${parentPath}/node_modules/${depName}` : `node_modules/${depName}`;
        packages.push({
          ecosystem: 'npm',
          name: depName,
          version,
          license: normalizeLicenseField(info.license || info.licenses),
          resolved: typeof info.resolved === 'string' ? info.resolved : '',
          integrity: typeof info.integrity === 'string' ? info.integrity : '',
          dev: Boolean(info.dev),
          optional: Boolean(info.optional),
          direct: depth === 1,
          hasInstallScript: Boolean(info.hasInstallScript),
          lifecycleHooks: [],
          locationPath: loc,
        });
        if (info.dependencies && typeof info.dependencies === 'object') {
          walkV1(info.dependencies, depth + 1, loc);
        }
      }
    };
    walkV1(json.dependencies, 1, '');
  }

  return {
    format: 'npm-package-lock',
    ecosystem: 'npm',
    lockfileVersion: String(lockfileVersion),
    rootProject: { name: rootName, version: rootVersion, license: rootLicense },
    packages,
  };
}

function parsePnpmPackageSpec(rawKey) {
  let key = String(rawKey || '').trim();
  if ((key.startsWith("'") && key.endsWith("'")) || (key.startsWith('"') && key.endsWith('"'))) {
    key = key.slice(1, -1);
  }
  if (key.startsWith('/')) key = key.slice(1);
  // Strip peer dependency suffix e.g. `@babel/core@7.24.0(@babel/types@7.24.0)` or `_@types+react@18.0.0`
  const parenIdx = key.indexOf('(');
  if (parenIdx > 0) key = key.slice(0, parenIdx);

  // Handle v5/v6 underscore peer notation `/pkg/1.2.3_peer@1.0.0` or `/@scope/pkg/1.2.3`
  if (key.startsWith('@')) {
    const slashIdx = key.indexOf('/');
    if (slashIdx !== -1) {
      const rest = key.slice(slashIdx + 1);
      const atIdx = rest.indexOf('@');
      if (atIdx !== -1) {
        const name = key.slice(0, slashIdx + 1 + atIdx);
        const ver = rest.slice(atIdx + 1).split('_')[0];
        return { name, version: ver };
      }
      const secondSlash = rest.indexOf('/');
      if (secondSlash !== -1) {
        const name = key.slice(0, slashIdx + 1 + secondSlash);
        const ver = rest.slice(secondSlash + 1).split('_')[0];
        return { name, version: ver };
      }
    }
  } else {
    const atIdx = key.indexOf('@');
    if (atIdx > 0) {
      return { name: key.slice(0, atIdx), version: key.slice(atIdx + 1).split('_')[0] };
    }
    const slashIdx = key.indexOf('/');
    if (slashIdx > 0) {
      return { name: key.slice(0, slashIdx), version: key.slice(slashIdx + 1).split('_')[0] };
    }
  }
  return null;
}

function unquoteYamlScalar(val) {
  const s = String(val || '').trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    return s.slice(1, -1);
  }
  return s;
}

function parsePnpmLock(rawText) {
  const lines = String(rawText || '').split(/\r?\n/);
  let lockfileVersion = '9.0';
  let section = '';
  const pkgMap = new Map();
  let currentRecord = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.match(/^(\s*)/)[1].length;
    const trimmed = line.trim();

    if (indent === 0) {
      currentRecord = null;
      const lvMatch = trimmed.match(/^lockfileVersion\s*:\s*(.+)$/);
      if (lvMatch) {
        lockfileVersion = unquoteYamlScalar(lvMatch[1]);
        continue;
      }
      if (/^(packages|snapshots)\s*:$/.test(trimmed)) {
        section = trimmed.replace(/\s*:$/, '');
      } else {
        section = '';
      }
      continue;
    }

    if ((section === 'packages' || section === 'snapshots') && indent === 2 && trimmed.endsWith(':')) {
      const rawKey = trimmed.slice(0, -1).trim();
      const parsed = parsePnpmPackageSpec(rawKey);
      if (!parsed) {
        currentRecord = null;
        continue;
      }
      const id = `${parsed.name}@${parsed.version}`;
      if (!pkgMap.has(id)) {
        pkgMap.set(id, {
          ecosystem: 'npm',
          name: parsed.name,
          version: parsed.version,
          license: '',
          resolved: '',
          integrity: '',
          dev: false,
          optional: false,
          direct: false,
          hasInstallScript: false,
          lifecycleHooks: [],
          locationPath: `pnpm:${id}`,
        });
      }
      currentRecord = pkgMap.get(id);
      continue;
    }

    if (currentRecord && indent >= 4) {
      // Inline resolution: {integrity: sha512-..., tarball: https://...}
      const inlineRes = trimmed.match(/^resolution\s*:\s*\{(.+)\}$/);
      if (inlineRes) {
        const body = inlineRes[1];
        const intMatch = body.match(/integrity\s*:\s*([^,}]+)/);
        if (intMatch) currentRecord.integrity = unquoteYamlScalar(intMatch[1]);
        const tarMatch = body.match(/tarball\s*:\s*([^,}]+)/);
        if (tarMatch) currentRecord.resolved = unquoteYamlScalar(tarMatch[1]);
        const repoMatch = body.match(/repo\s*:\s*([^,}]+)/);
        if (repoMatch && !currentRecord.resolved) currentRecord.resolved = unquoteYamlScalar(repoMatch[1]);
        continue;
      }
      const kv = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
      if (kv) {
        const [, k, rawV] = kv;
        const v = unquoteYamlScalar(rawV);
        if (k === 'integrity') currentRecord.integrity = v;
        else if (k === 'tarball' || k === 'repo') currentRecord.resolved = v;
        else if (k === 'license') currentRecord.license = v;
        else if (k === 'dev' && v === 'true') currentRecord.dev = true;
        else if (k === 'optional' && v === 'true') currentRecord.optional = true;
        else if (k === 'requiresBuild' && v === 'true') {
          currentRecord.hasInstallScript = true;
          if (!currentRecord.lifecycleHooks.includes('requiresBuild')) {
            currentRecord.lifecycleHooks.push('requiresBuild');
          }
        }
      }
    }
  }

  return {
    format: 'pnpm-lock',
    ecosystem: 'npm',
    lockfileVersion,
    rootProject: { name: 'pnpm-workspace', version: '0.0.0', license: '' },
    packages: Array.from(pkgMap.values()),
  };
}

function parseTomlPackageBlocks(rawText) {
  const lines = String(rawText || '').split(/\r?\n/);
  const blocks = [];
  let current = null;
  let subSection = '';
  let multilineKey = null;
  let multilineBuf = '';
  let bracketDepth = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Allow inline license comment hint `# license = "MIT"` inside [[package]]
    if (trimmed.startsWith('#')) {
      if (current) {
        const commentLic = trimmed.match(/^#\s*license\s*[:=]\s*["']?([^"']+)["']?$/i);
        if (commentLic && !current.license) {
          current.license = commentLic[1].trim();
        }
      }
      continue;
    }

    if (multilineKey) {
      multilineBuf += ' ' + trimmed;
      for (const ch of trimmed) {
        if (ch === '[') bracketDepth += 1;
        else if (ch === ']') bracketDepth -= 1;
      }
      if (bracketDepth <= 0) {
        current[multilineKey] = multilineBuf;
        multilineKey = null;
        multilineBuf = '';
      }
      continue;
    }

    if (trimmed === '[[package]]') {
      current = { _sub: {} };
      blocks.push(current);
      subSection = '';
      continue;
    }

    if (trimmed.startsWith('[')) {
      if (current && /^\[package\.[A-Za-z0-9_.-]+\]$/.test(trimmed)) {
        subSection = trimmed.slice('[package.'.length, -1);
      } else {
        current = null;
        subSection = '';
      }
      continue;
    }

    if (!current) continue;

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const valRaw = trimmed.slice(eqIdx + 1).trim();

    if (valRaw.startsWith('[')) {
      let depth = 0;
      for (const ch of valRaw) {
        if (ch === '[') depth += 1;
        else if (ch === ']') depth -= 1;
      }
      if (depth > 0) {
        multilineKey = subSection ? `${subSection}.${key}` : key;
        multilineBuf = valRaw;
        bracketDepth = depth;
        continue;
      }
    }

    const cleanVal = valRaw.replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    if (subSection) {
      current._sub[`${subSection}.${key}`] = cleanVal;
    } else {
      current[key] = cleanVal;
    }
  }

  return blocks;
}

function parseCargoLock(rawText) {
  const versionMatch = String(rawText).match(/^version\s*=\s*(\d+)/m);
  const lockfileVersion = versionMatch ? versionMatch[1] : '3';
  const blocks = parseTomlPackageBlocks(rawText);
  const packages = [];

  for (const b of blocks) {
    if (!b.name || !b.version) continue;
    const source = b.source || '';
    // Workspace root/path members in Cargo.lock have no `source`
    if (!source && blocks.length > 1 && packages.length === 0 && !b.checksum) {
      continue;
    }
    let resolved = '';
    if (source.startsWith('registry+')) {
      resolved = source.slice('registry+'.length);
    } else if (source.startsWith('git+')) {
      resolved = source;
    } else {
      resolved = source;
    }
    const integrity = b.checksum ? `sha256:${b.checksum}` : '';
    packages.push({
      ecosystem: 'cargo',
      name: b.name,
      version: b.version,
      license: b.license || '',
      resolved,
      integrity,
      dev: false,
      optional: false,
      direct: false,
      hasInstallScript: false,
      lifecycleHooks: [],
      locationPath: `cargo:${b.name}@${b.version}`,
    });
  }

  return {
    format: 'cargo-lock',
    ecosystem: 'cargo',
    lockfileVersion,
    rootProject: { name: 'cargo-workspace', version: '0.0.0', license: '' },
    packages,
  };
}

function parsePythonTomlLock(rawText, format) {
  const versionMatch = String(rawText).match(/^version\s*=\s*(\d+)/m);
  const lockfileVersion = versionMatch ? versionMatch[1] : '1';
  const blocks = parseTomlPackageBlocks(rawText);
  const packages = [];

  for (const b of blocks) {
    if (!b.name || !b.version) continue;
    // Skip virtual/editable root project in uv.lock (`source = { virtual = "." }` or `{ editable = "." }`)
    if (b.source && /\{\s*(?:virtual|editable)\s*=/.test(b.source)) {
      continue;
    }

    let resolved = '';
    let integrity = '';

    // uv.lock inline table: `source = { registry = "https://pypi.org/simple" }` or `{ git = "https://..." }` or `{ url = "http://..." }`
    if (b.source && b.source.startsWith('{')) {
      const urlM = b.source.match(/(?:registry|git|url)\s*=\s*"([^"]+)"/);
      if (urlM) {
        resolved = b.source.includes('git =') && !urlM[1].startsWith('git+')
          ? `git+${urlM[1]}`
          : urlM[1];
      }
    } else if (b._sub['source.url']) {
      const srcType = b._sub['source.type'] || '';
      const rawUrl = b._sub['source.url'];
      const ref = b._sub['source.resolved_reference'] || b._sub['source.reference'] || '';
      resolved = srcType === 'git'
        ? `git+${rawUrl}${ref ? `#${ref}` : ''}`
        : rawUrl;
    }

    // Extract sdist / wheels / files hash
    const hashCandidates = [b.sdist || '', b.wheels || '', b.files || ''].join(' ');
    const hashMatch = hashCandidates.match(/hash\s*=\s*"((?:sha256|sha512|sha1|md5):[A-Fa-f0-9]+)"/);
    if (hashMatch) {
      integrity = hashMatch[1];
    }
    const sdistUrlMatch = (b.sdist || '').match(/url\s*=\s*"([^"]+)"/);
    if (sdistUrlMatch && (!resolved || resolved.endsWith('/simple'))) {
      resolved = sdistUrlMatch[1];
    }

    const isDev = b.category === 'dev' || b.groups?.includes('dev');
    packages.push({
      ecosystem: 'pypi',
      name: b.name,
      version: b.version,
      license: b.license || '',
      resolved: resolved || 'https://pypi.org/simple',
      integrity,
      dev: Boolean(isDev),
      optional: b.optional === 'true',
      direct: false,
      hasInstallScript: false,
      lifecycleHooks: [],
      locationPath: `${format}:${b.name}@${b.version}`,
    });
  }

  return {
    format,
    ecosystem: 'pypi',
    lockfileVersion,
    rootProject: { name: 'python-project', version: '0.0.0', license: '' },
    packages,
  };
}

export function parseLockfile(rawText, options = {}) {
  const format = options.format || detectLockfileFormat(rawText, options.filename || '');
  if (format === 'npm-package-lock') return parseNpmPackageLock(rawText);
  if (format === 'pnpm-lock') return parsePnpmLock(rawText);
  if (format === 'cargo-lock') return parseCargoLock(rawText);
  if (format === 'uv-lock') return parsePythonTomlLock(rawText, 'uv-lock');
  if (format === 'poetry-lock') return parsePythonTomlLock(rawText, 'poetry-lock');
  throw new Error(`Unsupported lockfile format: ${format}`);
}

// ---------------------------------------------------------------------------
// 5. Supply-Chain Origin & Integrity Analyzers
// ---------------------------------------------------------------------------

const TRUSTED_REGISTRY_HOSTS = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'crates.io',
  'static.crates.io',
  'index.crates.io',
  'github.com', // Only for `github.com/rust-lang/crates.io-index`
]);

export function parseIntegrityDigest(rawIntegrity) {
  const s = String(rawIntegrity || '').trim();
  if (!s) return { present: false, algorithm: null, hex: '', isWeak: false };

  // SRI format: `sha512-Base64...` (may have multiple space-separated digests; pick strongest)
  if (/^(sha512|sha384|sha256|sha1|md5)-/i.test(s)) {
    const tokens = s.split(/\s+/).filter(Boolean);
    const rank = { sha512: 4, sha384: 3, sha256: 2, sha1: 1, md5: 0 };
    let chosen = tokens[0];
    for (const tok of tokens) {
      const algA = tok.split('-')[0].toLowerCase();
      const algB = chosen.split('-')[0].toLowerCase();
      if ((rank[algA] ?? -1) > (rank[algB] ?? -1)) chosen = tok;
    }
    const dashIdx = chosen.indexOf('-');
    const algLower = chosen.slice(0, dashIdx).toLowerCase();
    const b64 = chosen.slice(dashIdx + 1);
    const hex = base64ToHex(b64);
    const cdxAlg = algLower === 'sha512' ? 'SHA-512' : algLower === 'sha384' ? 'SHA-384' : algLower === 'sha256' ? 'SHA-256' : algLower === 'sha1' ? 'SHA-1' : 'MD5';
    return {
      present: true,
      algorithm: cdxAlg,
      hex,
      isWeak: algLower === 'sha1' || algLower === 'md5',
    };
  }

  // Colon hex format: `sha256:abcdef...`
  const colonMatch = s.match(/^(sha512|sha384|sha256|sha1|md5):([A-Fa-f0-9]+)$/i);
  if (colonMatch) {
    const algLower = colonMatch[1].toLowerCase();
    const hex = colonMatch[2].toLowerCase();
    const cdxAlg = algLower === 'sha512' ? 'SHA-512' : algLower === 'sha384' ? 'SHA-384' : algLower === 'sha256' ? 'SHA-256' : algLower === 'sha1' ? 'SHA-1' : 'MD5';
    return {
      present: true,
      algorithm: cdxAlg,
      hex,
      isWeak: algLower === 'sha1' || algLower === 'md5',
    };
  }

  return { present: true, algorithm: 'UNKNOWN', hex: '', isWeak: true };
}

export function inspectResolvedOrigin(resolvedStr) {
  const r = String(resolvedStr || '').trim();
  if (!r) return { issue: null };

  // 1. Cleartext HTTP
  if (/^(?:git\+)?http:\/\//i.test(r)) {
    return {
      issue: {
        code: 'SUPPLY_INSECURE_HTTP_ORIGIN',
        severity: 'CRITICAL',
        titleEn: `Cleartext HTTP package origin (${r})`,
        titleZh: `不安全的明文 HTTP 依赖拉取源（${r}）`,
        detailEn: 'Package tarball or git source is fetched over unencrypted HTTP, enabling trivial MITM code injection during CI builds.',
        detailZh: '依赖包通过未加密的明文 HTTP 拉取，攻击者可在构建或代理链路中直接实施中间人代码篡改。',
        remedyEn: 'Switch to HTTPS canonical registry URLs and regenerate the lockfile with SHA-512/SHA-256 integrity pins.',
        remedyZh: '改为官方 HTTPS 镜像源并重新生成带 SHA-512/SHA-256 完整性校验的锁文件。',
      },
    };
  }

  // 2. Git / GitHub mutable vs pinned ref
  if (/^(?:git\+|git:\/\/|github:| ssh:\/\/)/i.test(r) || /\.git(?:#|$)/i.test(r)) {
    // Allow official Rust crates.io index URL
    if (r === 'https://github.com/rust-lang/crates.io-index') return { issue: null };

    const hashIdx = r.indexOf('#');
    const frag = hashIdx !== -1 ? r.slice(hashIdx + 1).trim() : '';
    const isFullCommitSha = /^[0-9a-f]{40}$/i.test(frag) || /(?:^|&)rev=[0-9a-f]{40}/i.test(frag);
    if (!isFullCommitSha) {
      return {
        issue: {
          code: 'SUPPLY_UNPINNED_GIT_ORIGIN',
          severity: 'CRITICAL',
          titleEn: `Unpinned mutable Git dependency (${frag ? `#${frag}` : 'HEAD'})`,
          titleZh: `未锁定 40 位 Commit 哈希的可变 Git 依赖源（${frag ? `#${frag}` : '默认分支'}）`,
          detailEn: `Direct Git dependency "${r}" is not pinned to an immutable 40-char commit SHA; upstream branch force-push or tag rewrite silently alters production code.`,
          detailZh: `Git 依赖「${r}」未锁定不可变的 40 位提交哈希，上游一旦重写分支或标签即可静默注入恶意代码。`,
          remedyEn: 'Publish to a private registry with immutable version tarballs, or pin the exact 40-char commit SHA.',
          remedyZh: '发布至私有包仓库固定版本，或显式锁定完整的 40 位 Git Commit SHA。',
        },
      };
    }
    return {
      issue: {
        code: 'SUPPLY_DIRECT_GIT_ORIGIN',
        severity: 'MEDIUM',
        titleEn: 'Direct Git repository dependency bypasses registry malware scanning',
        titleZh: '直接引用外部 Git 仓库（绕过官方包仓库安全扫描）',
        detailEn: `Dependency "${r}" is pinned to a commit SHA, but bypasses npm/PyPI/crates.io immutable tarball retention and advisory feeds.`,
        detailZh: `依赖「${r}」虽已锁定提交哈希，但绕过了官方仓库的归档留存与漏洞通报索引。`,
        remedyEn: 'Vendor the repository internally or mirror verified releases in an artifact registry.',
        remedyZh: '建议将该依赖同步至团队内部制品库或内网镜像仓库统一托管。',
      },
    };
  }

  // 3. Non-standard external tarball host
  const httpsMatch = r.match(/^https:\/\/([^/:]+)(\/.*)?$/i);
  if (httpsMatch) {
    const host = httpsMatch[1].toLowerCase();
    const pathPart = httpsMatch[2] || '';
    if (host === 'github.com' && pathPart.startsWith('/rust-lang/crates.io-index')) {
      return { issue: null };
    }
    if (!TRUSTED_REGISTRY_HOSTS.has(host)) {
      return {
        issue: {
          code: 'SUPPLY_UNTRUSTED_TARBALL_HOST',
          severity: 'HIGH',
          titleEn: `Non-standard external tarball host (${host})`,
          titleZh: `非官方第三方远程压缩包域名（${host}）`,
          detailEn: `Package resolves from "${r}" outside canonical ecosystem registries; domain expiry or bucket takeover can hijack builds.`,
          detailZh: `依赖包从非官方仓库域名「${host}」拉取压缩包，若该外部域名过期或存储桶被接管将导致供应链投毒。`,
          remedyEn: 'Mirror third-party tarballs into your controlled artifact registry or switch to canonical upstream releases.',
          remedyZh: '将外部压缩包收敛至受控私有制品库，或切换回官方标准仓库版本。',
        },
      };
    }
  }

  return { issue: null };
}

// ---------------------------------------------------------------------------
// 6. Main LockShield Auditor Entrypoint
// ---------------------------------------------------------------------------

export function auditLockfile(rawText, options = {}) {
  const deploymentMode = DEPLOYMENT_MODES.includes(options.deploymentMode) ? options.deploymentMode : 'saas';
  const includeDevLicense = options.includeDev === true; // By default, dev-only licenses don't infect prod, while dev supply-chain hooks ALWAYS run!
  const failOnUnknownLicense = options.failOnUnknownLicense === true;
  const licenseOverrides = options.licenseOverrides && typeof options.licenseOverrides === 'object' ? options.licenseOverrides : {};
  const allowedPackages = new Set(Array.isArray(options.allowedPackages) ? options.allowedPackages : []);

  const parsed = parseLockfile(rawText, {
    format: options.format,
    filename: options.filename,
  });

  const findings = [];
  const auditedPackages = [];

  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  const licenseBreakdown = {
    SAFE: 0,
    CONDITIONAL: 0,
    REVIEW: 0,
    RESTRICTED: 0,
  };

  const pushFinding = (f) => {
    findings.push(f);
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  };

  for (const pkg of parsed.packages) {
    const pkgKeyExact = `${pkg.name}@${pkg.version}`;
    const intelKey = `${pkg.ecosystem}:${pkg.name.toLowerCase()}`;
    const isAllowlisted = allowedPackages.has(pkg.name) || allowedPackages.has(pkgKeyExact);

    let effectiveLicense = pkg.license;
    let licenseSource = effectiveLicense ? 'lockfile' : 'missing';

    if (licenseOverrides[pkgKeyExact]) {
      effectiveLicense = licenseOverrides[pkgKeyExact];
      licenseSource = 'override';
    } else if (licenseOverrides[pkg.name]) {
      effectiveLicense = licenseOverrides[pkg.name];
      licenseSource = 'override';
    } else if (!effectiveLicense && KNOWN_PACKAGE_LICENSES[intelKey]) {
      effectiveLicense = KNOWN_PACKAGE_LICENSES[intelKey];
      licenseSource = 'known-intelligence';
    }

    const policy = evaluateSpdxPolicy(effectiveLicense, deploymentMode);
    let effectiveVerdict = policy.verdict;

    if (isAllowlisted && effectiveVerdict === 'RESTRICTED') {
      effectiveVerdict = 'CONDITIONAL';
    } else if (pkg.dev && !includeDevLicense && (effectiveVerdict === 'RESTRICTED' || effectiveVerdict === 'REVIEW')) {
      // Dev-only build tools aren't shipped/hosted in production unless Non-Commercial (which prohibits commercial business use at build time too!)
      if (policy.category !== 'NON_COMMERCIAL_PROPRIETARY') {
        effectiveVerdict = 'SAFE';
      }
    }

    licenseBreakdown[effectiveVerdict] = (licenseBreakdown[effectiveVerdict] || 0) + 1;

    // Emit License Policy Findings
    if (effectiveVerdict === 'RESTRICTED') {
      const code =
        policy.category === 'NETWORK_COPYLEFT'
          ? 'LICENSE_NETWORK_COPYLEFT_CONTAMINATION'
          : policy.category === 'SOURCE_AVAILABLE_SAAS_BLOCKER'
          ? 'LICENSE_SOURCE_AVAILABLE_SAAS_BLOCKER'
          : policy.category === 'NON_COMMERCIAL_PROPRIETARY'
          ? 'LICENSE_NON_COMMERCIAL_BLOCKER'
          : 'LICENSE_STRONG_COPYLEFT_BLOCKER';

      pushFinding({
        code,
        category: 'LICENSE_COMPLIANCE',
        severity: 'CRITICAL',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'UNKNOWN',
        titleEn: `${pkg.name}@${pkg.version} carries deal-blocking ${effectiveLicense} under ${deploymentMode.toUpperCase()} mode`,
        titleZh: `${pkg.name}@${pkg.version} 含阻断级许可证 ${effectiveLicense}（当前模式：${deploymentMode.toUpperCase()}）`,
        detailEn: policy.reasonEn,
        detailZh: policy.reasonZh,
        remedyEn: `Replace ${pkg.name} with a permissive (MIT/Apache-2.0) alternative or isolate behind a clean-room external boundary.`,
        remedyZh: `建议将 ${pkg.name} 替换为 MIT / Apache-2.0 宽松许可替代库，或在并购/采购前完成商业授权核准。`,
      });
    } else if (effectiveVerdict === 'CONDITIONAL' && policy.severity === 'MEDIUM') {
      pushFinding({
        code: 'LICENSE_WEAK_COPYLEFT_NOTICE',
        category: 'LICENSE_COMPLIANCE',
        severity: 'MEDIUM',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense,
        titleEn: `${pkg.name}@${pkg.version} requires weak-copyleft attribution/linking care (${effectiveLicense})`,
        titleZh: `${pkg.name}@${pkg.version} 含弱传染协议义务（${effectiveLicense}）`,
        detailEn: policy.reasonEn,
        detailZh: policy.reasonZh,
        remedyEn: 'Include THIRD-PARTY-NOTICES in distributed artifacts and keep LGPL dynamically linked / MPL modified files open.',
        remedyZh: '在交付包中保留第三方版权声明（LGPL 保持动态链接，MPL 若修改原文件需公开对应文件）。',
      });
    } else if (effectiveVerdict === 'REVIEW') {
      const isMissing = !effectiveLicense;
      if (!isMissing || failOnUnknownLicense) {
        pushFinding({
          code: isMissing ? 'LICENSE_MISSING_IDENTIFIER' : 'LICENSE_MANUAL_REVIEW_REQUIRED',
          category: 'LICENSE_COMPLIANCE',
          severity: isMissing && failOnUnknownLicense ? 'HIGH' : 'MEDIUM',
          package: pkg.name,
          version: pkg.version,
          ecosystem: pkg.ecosystem,
          license: effectiveLicense || 'NOASSERTION',
          titleEn: isMissing
            ? `${pkg.name}@${pkg.version} has no declared SPDX license in lockfile`
            : `${pkg.name}@${pkg.version} license (${effectiveLicense}) requires boundary review`,
          titleZh: isMissing
            ? `${pkg.name}@${pkg.version} 缺失许可证声明（NOASSERTION）`
            : `${pkg.name}@${pkg.version} 许可证（${effectiveLicense}）需人工确认边界`,
          detailEn: policy.reasonEn,
          detailZh: policy.reasonZh,
          remedyEn: isMissing
            ? 'Inspect upstream LICENSE file and record an explicit SPDX identifier in licenseOverrides.'
            : 'Verify the package is not bundled into proprietary client-side JS/WASM assets.',
          remedyZh: isMissing
            ? '核查该包仓库的 LICENSE 原文，并在豁免/覆盖表中补齐标准 SPDX 标识。'
            : '确认该依赖仅在服务端运行，未被打包进下发给浏览器或客户端的产物。',
        });
      }
    }

    // Supply-Chain Check 1: Install Scripts / Lifecycle Hooks (applies to BOTH prod and dev dependencies!)
    if (pkg.hasInstallScript && !isAllowlisted) {
      const hooksLabel = pkg.lifecycleHooks.length > 0 ? pkg.lifecycleHooks.join(', ') : 'hasInstallScript: true';
      pushFinding({
        code: 'SUPPLY_LIFECYCLE_INSTALL_SCRIPT',
        category: 'SUPPLY_CHAIN',
        severity: 'HIGH',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'NOASSERTION',
        titleEn: `${pkg.name}@${pkg.version} executes install-time lifecycle scripts (${hooksLabel})`,
        titleZh: `${pkg.name}@${pkg.version} 声明了安装期自动执行脚本（${hooksLabel}）`,
        detailEn: `Lifecycle hooks execute arbitrary shell/Node commands on developer laptops and CI runners during install${pkg.dev ? ' (even as a devDependency)' : ''}.`,
        detailZh: `安装期脚本会在开发者本机与 CI 构建机上执行任意命令${pkg.dev ? '（即便属于 devDependencies 也会在安装时触发）' : ''}，是凭证窃取蠕虫的首要入口。`,
        remedyEn: 'Run `npm ci --ignore-scripts` in CI and explicitly allowlist only verified native addons.',
        remedyZh: '在 CI 中启用 `--ignore-scripts` 默认禁跑安装脚本，仅对确需编译原生模块的受信包放行。',
      });
    }

    // Supply-Chain Check 2: Resolved Origin
    const originCheck = inspectResolvedOrigin(pkg.resolved);
    if (originCheck.issue && !isAllowlisted) {
      pushFinding({
        ...originCheck.issue,
        category: 'SUPPLY_CHAIN',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'NOASSERTION',
      });
    }

    // Supply-Chain Check 3: Cryptographic Integrity Digest
    const digest = parseIntegrityDigest(pkg.integrity);
    if (!digest.present && pkg.resolved && !isAllowlisted) {
      pushFinding({
        code: 'SUPPLY_MISSING_INTEGRITY_HASH',
        category: 'SUPPLY_CHAIN',
        severity: 'MEDIUM',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'NOASSERTION',
        titleEn: `${pkg.name}@${pkg.version} is missing a cryptographic integrity hash`,
        titleZh: `${pkg.name}@${pkg.version} 缺失密码学完整性校验哈希`,
        detailEn: 'Without an SHA-512 or SHA-256 lockfile digest, package managers cannot detect tampered upstream tarballs.',
        detailZh: '锁文件中缺少 SHA-512 / SHA-256 摘要，安装器无法拦截被篡改的远程压缩包。',
        remedyEn: 'Regenerate lockfile with a modern package manager to pin SHA-512/SHA-256 digests.',
        remedyZh: '使用新版包管理器重新锁定依赖，补齐 SHA-512 / SHA-256 摘要。',
      });
    } else if (digest.isWeak && !isAllowlisted) {
      pushFinding({
        code: 'SUPPLY_WEAK_INTEGRITY_SHA1',
        category: 'SUPPLY_CHAIN',
        severity: 'HIGH',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'NOASSERTION',
        titleEn: `${pkg.name}@${pkg.version} relies on deprecated ${digest.algorithm} integrity digest`,
        titleZh: `${pkg.name}@${pkg.version} 仍使用已淘汰的弱哈希算法（${digest.algorithm}）`,
        detailEn: 'SHA-1/MD5 integrity digests are vulnerable to chosen-prefix collisions and commonly indicate stale registry metadata.',
        detailZh: 'SHA-1 / MD5 已被证实存在碰撞攻击风险，无法满足企业软件供应链与安全合规基线。',
        remedyEn: 'Clean-regenerate lockfile against an HTTPS registry serving SHA-512 / SHA-256 SRI hashes.',
        remedyZh: '清理旧锁文件缓存并在官方 HTTPS 源下重新生成 SHA-512 / SHA-256 校验值。',
      });
    }

    // Supply-Chain Check 4: Typosquatting against Top Ecosystem Packages
    const typo = detectTyposquat(pkg.name, pkg.ecosystem);
    if (typo && !isAllowlisted) {
      pushFinding({
        code: 'SUPPLY_TYPOSQUAT_SUSPECT',
        category: 'SUPPLY_CHAIN',
        severity: 'CRITICAL',
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        license: effectiveLicense || 'NOASSERTION',
        titleEn: `Suspected typosquat "${pkg.name}" (${typo.technique} of popular "${typo.targetPackage}")`,
        titleZh: `高度疑似仿冒投毒包「${pkg.name}」（与热门库「${typo.targetPackage}」仅差 1 处拼写）`,
        detailEn: `"${pkg.name}" differs from top ${pkg.ecosystem} package "${typo.targetPackage}" by 1 edit (${typo.technique}), a classic dependency confusion / typosquat pattern.`,
        detailZh: `包名「${pkg.name}」与生态高频核心库「${typo.targetPackage}」极为相似（${typo.technique}），极可能是拼写输错引入的恶意仿冒包。`,
        remedyEn: `Immediately verify package authorship and replace "${pkg.name}" with "${typo.targetPackage}" if unintended.`,
        remedyZh: `立即停止构建并核对包作者，若属拼写笔误请即刻更正为官方正版「${typo.targetPackage}」。`,
      });
    }

    auditedPackages.push({
      ...pkg,
      purl: buildPackageUrl(pkg.ecosystem, pkg.name, pkg.version),
      effectiveLicense: effectiveLicense || 'NOASSERTION',
      licenseSource,
      policyVerdict: effectiveVerdict,
      policyCategory: policy.category,
      selectedLicense: policy.selectedLicense,
      digest,
      typosquatSuspect: typo,
    });
  }

  // Sort findings by severity rank then package name for deterministic output
  const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  findings.sort((a, b) => {
    const diff = (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9);
    if (diff !== 0) return diff;
    return `${a.package}@${a.version}`.localeCompare(`${b.package}@${b.version}`);
  });

  const penalty =
    counts.CRITICAL * 35 +
    counts.HIGH * 15 +
    counts.MEDIUM * 6 +
    counts.LOW * 2;
  const complianceScore = Math.max(0, 100 - penalty);

  const status =
    counts.CRITICAL > 0 || counts.HIGH > 0
      ? 'BLOCKED'
      : counts.MEDIUM > 0
      ? 'REVIEW'
      : 'PASS';

  return {
    engineVersion: LOCKSHIELD_VERSION,
    status,
    complianceScore,
    deploymentMode,
    lockfileFormat: parsed.format,
    ecosystem: parsed.ecosystem,
    lockfileVersion: parsed.lockfileVersion,
    rootProject: parsed.rootProject,
    totalPackages: auditedPackages.length,
    prodPackages: auditedPackages.filter((p) => !p.dev).length,
    devPackages: auditedPackages.filter((p) => p.dev).length,
    counts,
    licenseBreakdown,
    findings,
    packages: auditedPackages,
  };
}

// ---------------------------------------------------------------------------
// 7. Package URL (`purl`) & Deterministic CycloneDX 1.5 SBOM Exporter
// ---------------------------------------------------------------------------

export function buildPackageUrl(ecosystem, name, version) {
  const eco = String(ecosystem || 'npm').toLowerCase();
  const ver = encodeURIComponent(String(version || '0.0.0'));
  if (eco === 'npm') {
    if (name.startsWith('@') && name.includes('/')) {
      const [scope, pkg] = name.split('/');
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${ver}`;
    }
    return `pkg:npm/${encodeURIComponent(name)}@${ver}`;
  }
  if (eco === 'pypi') {
    // PEP 503 normalized lowercase with '-' for PyPI purl spec
    const normPy = String(name).toLowerCase().replace(/[-_.]+/g, '-');
    return `pkg:pypi/${encodeURIComponent(normPy)}@${ver}`;
  }
  if (eco === 'cargo') {
    return `pkg:cargo/${encodeURIComponent(name)}@${ver}`;
  }
  return `pkg:generic/${encodeURIComponent(name)}@${ver}`;
}

function formatCycloneDxLicenses(effectiveLicense) {
  const lic = String(effectiveLicense || '').trim();
  if (!lic || lic === 'NOASSERTION' || lic === 'UNKNOWN') return [];
  if (/\b(OR|AND|WITH)\b/i.test(lic) || lic.includes('(')) {
    return [{ expression: preprocessSpdxExpression(lic) }];
  }
  const canonical = normalizeSingleToken(lic);
  const upper = canonical.toUpperCase();
  if (
    CANONICAL_SPDX_CASE[upper] ||
    PERMISSIVE_LICENSES.has(upper) ||
    WEAK_COPYLEFT_LICENSES.has(upper) ||
    STRONG_BINARY_COPYLEFT_LICENSES.has(upper) ||
    NETWORK_COPYLEFT_LICENSES.has(upper)
  ) {
    return [{ license: { id: canonical } }];
  }
  return [{ license: { name: lic } }];
}

export function exportCycloneDx15Sbom(auditReport, options = {}) {
  const timestamp = options.referenceTimeIso || '2026-11-29T00:00:00Z';
  const appName = options.applicationName || auditReport.rootProject?.name || 'lockshield-audited-app';
  const appVersion = options.applicationVersion || auditReport.rootProject?.version || '1.0.0';
  const rootRef = `pkg:application/${encodeURIComponent(appName)}@${encodeURIComponent(appVersion)}`;

  // Deduplicate components by canonical purl and sort deterministically
  const byPurl = new Map();
  for (const pkg of auditReport.packages) {
    if (options.excludeDev && pkg.dev) continue;
    if (!byPurl.has(pkg.purl)) {
      byPurl.set(pkg.purl, pkg);
    }
  }
  const sortedPkgs = Array.from(byPurl.values()).sort((a, b) => a.purl.localeCompare(b.purl));

  const seedPayload = sortedPkgs.map((p) => `${p.purl}|${p.digest.hex}|${p.effectiveLicense}`).join('\n');
  const serialNumber = `urn:uuid:${deterministicUuidFromSeed(`${appName}@${appVersion}\n${seedPayload}`)}`;

  const components = sortedPkgs.map((pkg) => {
    let group;
    let bareName = pkg.name;
    if (pkg.ecosystem === 'npm' && pkg.name.startsWith('@') && pkg.name.includes('/')) {
      const [sc, nm] = pkg.name.split('/');
      group = sc;
      bareName = nm;
    }

    const comp = {
      type: 'library',
      'bom-ref': pkg.purl,
      ...(group ? { group } : {}),
      name: bareName,
      version: pkg.version,
      purl: pkg.purl,
      scope: pkg.dev || pkg.optional ? 'optional' : 'required',
    };

    if (pkg.digest.present && pkg.digest.hex && pkg.digest.algorithm !== 'UNKNOWN') {
      comp.hashes = [
        {
          alg: pkg.digest.algorithm,
          content: pkg.digest.hex,
        },
      ];
    }

    const licArr = formatCycloneDxLicenses(pkg.effectiveLicense);
    if (licArr.length > 0) {
      comp.licenses = licArr;
    }

    if (pkg.resolved && /^https?:\/\//i.test(pkg.resolved)) {
      comp.externalReferences = [
        {
          type: 'distribution',
          url: pkg.resolved,
        },
      ];
    }

    comp.properties = [
      { name: 'lockshield:deploymentMode', value: auditReport.deploymentMode },
      { name: 'lockshield:policyVerdict', value: pkg.policyVerdict },
      { name: 'lockshield:hasInstallScript', value: String(pkg.hasInstallScript) },
      { name: 'lockshield:devDependency', value: String(pkg.dev) },
    ];

    return comp;
  });

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      lifecycles: [{ phase: 'build' }],
      tools: {
        components: [
          {
            type: 'application',
            name: 'LockShield',
            version: LOCKSHIELD_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: appName,
        version: appVersion,
      },
    },
    components,
    dependencies: [
      {
        ref: rootRef,
        dependsOn: components.map((c) => c['bom-ref']),
      },
    ],
  };
}

// ---------------------------------------------------------------------------
// 8. M&A / Enterprise Procurement Markdown & CSV Exporters
// ---------------------------------------------------------------------------

export function exportMarkdownDueDiligenceReport(auditReport, options = {}) {
  const lang = options.lang === 'zh' ? 'zh' : 'en';
  const cdx = exportCycloneDx15Sbom(auditReport, options);

  if (lang === 'zh') {
    const lines = [
      `# LockShield 开源合规与软件供应链尽调审计报告`,
      ``,
      `- **审计结论**：**${auditReport.status}**（合规分 \`${auditReport.complianceScore}/100\`）`,
      `- **业务分发场景**：\`${auditReport.deploymentMode.toUpperCase()}\`（${
        auditReport.deploymentMode === 'saas'
          ? '商业 SaaS 网络服务'
          : auditReport.deploymentMode === 'binary'
          ? '商业客户端 / 私有化部署分发'
          : '企业纯内部自用工具'
      }）`,
      `- **锁文件格式**：\`${auditReport.lockfileFormat}\`（生态：\`${auditReport.ecosystem}\`，总依赖 \`${auditReport.totalPackages}\` 个，生产 \`${auditReport.prodPackages}\` / 开发 \`${auditReport.devPackages}\`）`,
      `- **CycloneDX 1.5 SBOM 序列号**：\`${cdx.serialNumber}\``,
      ``,
      `## 一、风险分级汇总`,
      ``,
      `| 严重级别 | 检出数量 |`,
      `| :--- | ---: |`,
      `| CRITICAL（法务/供应链一票否决） | ${auditReport.counts.CRITICAL} |`,
      `| HIGH（高危安装脚本/弱哈希/未知源） | ${auditReport.counts.HIGH} |`,
      `| MEDIUM（弱传染声明/边界复核） | ${auditReport.counts.MEDIUM} |`,
      ``,
    ];

    if (auditReport.findings.length === 0) {
      lines.push(`> 全部 ${auditReport.totalPackages} 个依赖均通过开源许可证策略与供应链完整性核验。`, ``);
    } else {
      lines.push(`## 二、阻断项与整改清单`, ``);
      lines.push(`| 级别 | 规则编码 | 依赖包 | 许可证 | 风险说明与整改动作 |`);
      lines.push(`| :--- | :--- | :--- | :--- | :--- |`);
      for (const f of auditReport.findings) {
        lines.push(
          `| **${f.severity}** | \`${f.code}\` | \`${f.package}@${f.version}\` | \`${f.license}\` | ${f.titleZh} — ${f.remedyZh} |`
        );
      }
      lines.push(``);
    }
    return lines.join('\n');
  }

  const lines = [
    `# LockShield Open-Source License & Supply-Chain Due-Diligence Report`,
    ``,
    `- **Audit Verdict**: **${auditReport.status}** (\`${auditReport.complianceScore}/100\`)`,
    `- **Target Distribution Mode**: \`${auditReport.deploymentMode.toUpperCase()}\``,
    `- **Lockfile Format**: \`${auditReport.lockfileFormat}\` (\`${auditReport.ecosystem}\` · \`${auditReport.totalPackages}\` packages: \`${auditReport.prodPackages}\` prod, \`${auditReport.devPackages}\` dev)`,
    `- **CycloneDX 1.5 Serial Number**: \`${cdx.serialNumber}\``,
    ``,
    `## 1. Risk Breakdown`,
    ``,
    `| Severity | Count |`,
    `| :--- | ---: |`,
    `| CRITICAL (M&A / SaaS Copyleft or Supply-Chain Blockers) | ${auditReport.counts.CRITICAL} |`,
    `| HIGH (Install Scripts, Weak SHA-1, Untrusted Tarballs) | ${auditReport.counts.HIGH} |`,
    `| MEDIUM (Weak Copyleft Attribution / Boundary Review) | ${auditReport.counts.MEDIUM} |`,
    ``,
  ];

  if (auditReport.findings.length === 0) {
    lines.push(`> All ${auditReport.totalPackages} dependencies passed license policy and supply-chain verification.`, ``);
  } else {
    lines.push(`## 2. Findings & Remediation Schedule`, ``);
    lines.push(`| Severity | Rule Code | Package | License | Summary & Remediation |`);
    lines.push(`| :--- | :--- | :--- | :--- | :--- |`);
    for (const f of auditReport.findings) {
      lines.push(
        `| **${f.severity}** | \`${f.code}\` | \`${f.package}@${f.version}\` | \`${f.license}\` | ${f.titleEn} — ${f.remedyEn} |`
      );
    }
    lines.push(``);
  }

  return lines.join('\n');
}

export function exportBomCsv(auditReport, options = {}) {
  const lang = options.lang === 'zh' ? 'zh' : 'en';
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const headers = [
    'Package_PURL',
    'Name',
    'Version',
    'Scope',
    'License_Expression',
    'Policy_Verdict',
    'Install_Script',
    'Hash_Algorithm',
    'Resolved_Origin',
    'Finding_Summary',
  ];
  const rows = [headers.map(esc).join(',')];

  for (const pkg of auditReport.packages) {
    const pkgFindings = auditReport.findings
      .filter((f) => f.package === pkg.name && f.version === pkg.version)
      .map((f) => `${f.code}: ${lang === 'zh' ? f.titleZh : f.titleEn}`)
      .join(' | ');
    rows.push(
      [
        pkg.purl,
        pkg.name,
        pkg.version,
        pkg.dev ? 'dev' : 'prod',
        pkg.effectiveLicense,
        pkg.policyVerdict,
        pkg.hasInstallScript ? 'YES' : 'NO',
        pkg.digest.algorithm || 'MISSING',
        pkg.resolved,
        pkgFindings || 'OK',
      ]
        .map(esc)
        .join(',')
    );
  }

  return '\uFEFF' + rows.join('\r\n') + '\r\n';
}
