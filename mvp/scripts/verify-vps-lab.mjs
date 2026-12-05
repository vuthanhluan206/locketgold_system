#!/usr/bin/env node
/**
 * End-to-end verification suite targeting a live HTTPS/HTTP MVP deployment on VPS.
 * Verifies TLS handshake/certificate, /health, /api/connection-check, Lab CA & mobileconfig
 * security boundaries, all 8 Gold fixture scenarios, error handling, and stability burst.
 *
 * Usage:
 *   node scripts/verify-vps-lab.mjs https://lab.vuthanhluan.bond
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { BLOCKED_THIRD_PARTY_DOMAINS } from '../src/config.js';
import { FIXTURE_SCENARIOS } from '../src/fixtures.js';

const args = process.argv.slice(2);
const allowNoCa = args.includes('--allow-no-ca');
const baseUrl = (args.find((a) => !a.startsWith('--')) || '').trim().replace(/\/+$/, '');
if (!baseUrl) {
  console.error('Usage: node scripts/verify-vps-lab.mjs <https://your-lab-domain> [--allow-no-ca]');
  process.exit(1);
}

const parsedBase = new URL(baseUrl);

async function probeTls(hostname, port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 8000,
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        const info = {
          authorized: socket.authorized,
          authorizationError: socket.authorizationError || null,
          protocol: socket.getProtocol(),
          cipher: socket.getCipher()?.name || null,
          subject: cert.subject || null,
          issuer: cert.issuer || null,
          subjectaltname: cert.subjectaltname || null,
          valid_from: cert.valid_from || null,
          valid_to: cert.valid_to || null,
        };
        socket.end();
        resolve(info);
      },
    );
    socket.on('timeout', () => {
      socket.destroy(new Error(`TLS handshake timeout connecting to ${hostname}:${port}`));
    });
    socket.on('error', (err) => reject(err));
  });
}

async function call(path, options = {}) {
  const started = performance.now();
  const res = await fetch(`${baseUrl}${path}`, options);
  const text = await res.text();
  const buf = Buffer.from(text, 'utf8');
  return {
    status: res.status,
    headers: res.headers,
    text,
    durationMs: Math.round(performance.now() - started),
    sizeBytes: buf.length,
  };
}

async function callBinary(path, options = {}) {
  const res = await fetch(`${baseUrl}${path}`, options);
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, buf };
}

console.log(`=== VERIFYING VPS LAB ENDPOINT: ${baseUrl} ===`);

// 0. TLS Certificate & Handshake Check (when HTTPS)
if (parsedBase.protocol === 'https:') {
  const tlsPort = Number(parsedBase.port || 443);
  const tlsInfo = await probeTls(parsedBase.hostname, tlsPort);
  console.log('[INFO] TLS handshake:', tlsInfo);
  assert.equal(
    tlsInfo.authorized,
    true,
    `TLS certificate is not publicly trusted: ${tlsInfo.authorizationError}`,
  );
  console.log(
    `[PASS] TLS verified: ${tlsInfo.protocol} (${tlsInfo.cipher}), SAN=${tlsInfo.subjectaltname}`,
  );
}

// 1. Health & Connection Check
const h = await call('/health');
assert.equal(h.status, 200, `/health returned ${h.status}`);
assert.equal(h.headers.get('x-content-type-options'), 'nosniff');
const hJson = JSON.parse(h.text);
assert.equal(hJson.status, 'ok');
assert.equal(hJson.database, 'none');
assert.equal(hJson.custom_doh, 'disabled');
console.log('[PASS] /health:', hJson);

const conn = await call('/api/connection-check', {
  headers: { Authorization: 'Bearer vps_test_secret_token', 'X-Api-Key': 'secret_api_key' },
});
assert.equal(conn.status, 200);
assert.equal(conn.headers.get('x-content-type-options'), 'nosniff');
const connJson = JSON.parse(conn.text);
assert.equal(connJson.sanitized_headers.authorization, '[REDACTED]');
assert.equal(connJson.sanitized_headers['x-api-key'], '[REDACTED]');
if (parsedBase.protocol === 'https:') {
  assert.equal(connJson.effective_protocol, 'https');
}
console.log('[PASS] /api/connection-check: effective_protocol =', connJson.effective_protocol);

// 2. Certificate & Mobileconfig
const certRes = await call('/api/cert/info');
assert.equal(certRes.status, 200);
const certJson = JSON.parse(certRes.text);
console.log('[INFO] /api/cert/info lab_ca.configured =', certJson.lab_ca.configured);

if (!allowNoCa) {
  assert.equal(
    certJson.lab_ca.configured,
    true,
    'Lab Root CA must be configured on VPS (pass --allow-no-ca only for local CA-less smoke runs)',
  );
}

if (certJson.lab_ca.configured) {
  assert.equal(certJson.lab_ca.ca, true);
  assert.equal(certJson.lab_ca.selfSigned, true, 'Lab Root CA must be self-signed');
  if (parsedBase.protocol === 'https:') {
    assert.equal(
      certJson.lab_ca.hasNameConstraints,
      true,
      'VPS Lab Root CA must enforce NameConstraints to stay scoped to Lab domain',
    );
    assert.equal(
      certJson.lab_ca.hasKeyUsage,
      true,
      'VPS Lab Root CA must include KeyUsage (keyCertSign, cRLSign)',
    );
  }

  const derRes = await callBinary('/api/cert/lab-ca.cer');
  assert.equal(derRes.status, 200);
  assert.equal(derRes.headers.get('cache-control'), 'no-store');
  assert.equal(derRes.headers.get('x-lab-ca-sha256'), certJson.lab_ca.sha256Fingerprint);
  const parsedCa = new crypto.X509Certificate(derRes.buf);
  assert.equal(parsedCa.ca, true);
  assert.equal(derRes.buf.toString('utf8').includes('PRIVATE KEY'), false);

  const pemRes = await call('/api/cert/lab-ca.cer?format=pem');
  assert.equal(pemRes.status, 200);
  assert.equal(pemRes.headers.get('cache-control'), 'no-store');
  assert.equal(pemRes.text.includes('BEGIN CERTIFICATE'), true);
  assert.equal(pemRes.text.includes('PRIVATE KEY'), false);

  const headMc = await call('/api/mobileconfig/root_ca_only', { method: 'HEAD' });
  assert.equal(headMc.status, 200);
  assert.equal(headMc.headers.get('content-type'), 'application/x-apple-aspen-config');
  assert.equal(headMc.headers.get('cache-control'), 'no-store');

  const getMc = await call('/api/mobileconfig/root_ca_only');
  assert.equal(getMc.status, 200);
  assert.equal(getMc.headers.get('content-type'), 'application/x-apple-aspen-config');
  assert.equal(getMc.headers.get('cache-control'), 'no-store');
  assert.equal(getMc.headers.get('x-mobileconfig-mode'), 'root_ca_only');
  assert.equal(getMc.headers.get('x-lab-ca-sha256'), certJson.lab_ca.sha256Fingerprint);
  const actualXmlSha256 = crypto.createHash('sha256').update(getMc.text, 'utf8').digest('hex');
  assert.equal(getMc.headers.get('x-mobileconfig-sha256'), actualXmlSha256);
  assert.equal(getMc.text.includes('PRIVATE KEY'), false);
  assert.equal(getMc.text.includes('<key>PayloadRemovalDisallowed</key>\n    <false/>'), true);

  // Apple's standard plist DTD URL is metadata, not a configured DNS target.
  const lowerXml = getMc.text.replace(/<!DOCTYPE[^>]*>/gi, '').toLowerCase();
  for (const blocked of BLOCKED_THIRD_PARTY_DOMAINS) {
    assert.equal(
      lowerXml.includes(blocked),
      false,
      `Security boundary violation: blocked third-party domain "${blocked}" found in mobileconfig`,
    );
  }
  console.log(
    '[PASS] Lab CA (.cer/.pem) & /api/mobileconfig/root_ca_only verified (SHA-256:',
    actualXmlSha256,
    ')',
  );
}

// 3. All 8 Gold Fixture Scenarios
const expectedAuth = {
  valid: true,
  expired: false,
  revoked: false,
  nonexistent: false,
  missing_fields: false,
  inconsistent: false,
  unverified: false,
  ui_server_desync: false,
};

for (const scenario of FIXTURE_SCENARIOS) {
  const r = await call(`/api/fixtures/${scenario}?uid=vps_lab_user`);
  assert.equal(r.status, 200, `/api/fixtures/${scenario} returned ${r.status}`);
  assert.equal(r.headers.get('x-lab-simulated'), 'true');
  const parsed = JSON.parse(r.text);
  assert.equal(
    parsed._lab_simulation.evaluation.strict_server_gold_authorized,
    expectedAuth[scenario],
    `Mismatch on scenario=${scenario}`,
  );
  console.log(
    `[PASS] /api/fixtures/${scenario}: ui=${parsed._lab_simulation.evaluation.naive_ui_gold_displayed}, strict_server=${parsed._lab_simulation.evaluation.strict_server_gold_authorized}`,
  );
}

// 4. Invalid request / Malformed JSON / Oversized body / Method not allowed / Level 3 guard
const r405 = await call('/health', { method: 'POST' });
assert.equal(r405.status, 405);

const r400 = await call('/api/test-results', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: '{bad_json',
});
assert.equal(r400.status, 400);

const r413 = await call('/api/test-results', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ level: 2, status: 'PASS', pad: 'a'.repeat(70 * 1024) }),
});
assert.equal(r413.status, 413);

const r422 = await call('/api/test-results', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    level: 3,
    scenario: 'VPS guard check',
    status: 'PASS',
    evidence_source: 'lab_fixture',
  }),
});
assert.equal(r422.status, 422);
const summaryRes = await call('/api/test-results/summary');
assert.equal(summaryRes.status, 200);
const summaryJson = JSON.parse(summaryRes.text);
assert.equal(typeof summaryJson.count, 'number');
console.log('[PASS] Error handling (400/405/413/422), summary endpoint & Level 3 fixture guard verified');

// 5. Concurrent Stability Burst (10 requests)
const burstPaths = [
  ...Array.from({ length: 5 }, () => '/health'),
  ...Array.from({ length: 5 }, () => '/api/connection-check'),
];
const burstResults = await Promise.all(burstPaths.map((p) => call(p)));
for (const br of burstResults) {
  assert.equal(br.status, 200, `Stability burst failed with status ${br.status}`);
  JSON.parse(br.text);
}
const avgMs = Math.round(burstResults.reduce((sum, r) => sum + r.durationMs, 0) / burstResults.length);
const maxMs = Math.max(...burstResults.map((r) => r.durationMs));
console.log(`[PASS] Stability burst (10/10 HTTP 200): avg=${avgMs}ms, max=${maxMs}ms on ${baseUrl}`);
