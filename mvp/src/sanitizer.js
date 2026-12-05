/**
 * Sensitive-data redaction utilities for logs, diagnostics, and test-result collection.
 * Strips authorization headers, tokens, secrets, private keys, JWTs, receipts, and emails.
 */

const SENSITIVE_HEADER_KEYS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-firebase-token',
  'x-receipt-data',
  'x-revenuecat-api-key',
  'x-locket-token',
  'x-client-secret',
]);

const SENSITIVE_FIELD_PATTERNS = [
  /token/i,
  /secret/i,
  /password/i,
  /passwd/i,
  /private_?key/i,
  /receipt/i,
  /authorization/i,
  /cookie/i,
  /^email$/i,
  /refresh/i,
];

const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._\-~+/=]+/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

export function sanitizeString(value) {
  if (typeof value !== 'string') return value;
  return value
    .replace(PEM_PRIVATE_KEY_RE, '[REDACTED_PRIVATE_KEY]')
    .replace(BEARER_RE, 'Bearer [REDACTED]')
    .replace(JWT_RE, '[REDACTED_JWT]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]');
}

export function sanitizeHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (SENSITIVE_HEADER_KEYS.has(lower)) {
      out[k] = '[REDACTED]';
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) => sanitizeString(String(item)));
    } else {
      out[k] = sanitizeString(String(v));
    }
  }
  return out;
}

export function sanitizeValue(input, depth = 0) {
  if (depth > 8) return '[MAX_DEPTH]';
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') return sanitizeString(input);
  if (typeof input !== 'object') return input;
  if (Array.isArray(input)) {
    return input.map((item) => sanitizeValue(item, depth + 1));
  }
  const out = {};
  for (const [key, val] of Object.entries(input)) {
    if (SENSITIVE_FIELD_PATTERNS.some((re) => re.test(key))) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = sanitizeValue(val, depth + 1);
    }
  }
  return out;
}

export function writeLog(level, event, details = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    ...sanitizeValue(details),
  };
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}
