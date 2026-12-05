#!/usr/bin/env node
/**
 * End-to-end verification suite targeting a live HTTPS/HTTP MVP deployment on VPS.
 * Usage:
 *   node scripts/verify-vps-lab.mjs https://lab.vuthanhluan.bond
 */
import assert from 'node:assert/strict';
import { FIXTURE_SCENARIOS } from '../src/fixtures.js';

const baseUrl = (process.argv[2] || '').trim().replace(/\/+$/, '');
if (!baseUrl) {
  console.error('Usage: node scripts/verify-vps-lab.mjs <https://your-lab-domain>');
  process.exit(1);
}

async function call(path, options = {}) {
  const res = await fetch(`${baseUrl}${path}`, options);
  const text = await res.text();
  return { status: res.status, headers: res.headers, text };
}

console.log(`=== VERIFYING VPS LAB ENDPOINT: ${baseUrl} ===`);

// 1. Health & Connection Check
const h = await call('/health');
assert.equal(h.status, 200, `/health returned ${h.status}`);
const hJson = JSON.parse(h.text);
assert.equal(hJson.status, 'ok');
assert.equal(hJson.database, 'none');
console.log('[PASS] /health:', hJson);

const conn = await call('/api/connection-check', {
  headers: { Authorization: 'Bearer vps_test_secret_token', 'X-Api-Key': 'secret_api_key' },
});
assert.equal(conn.status, 200);
const connJson = JSON.parse(conn.text);
assert.equal(connJson.sanitized_headers.authorization, '[REDACTED]');
assert.equal(connJson.sanitized_headers['x-api-key'], '[REDACTED]');
if (baseUrl.startsWith('https://')) {
  assert.equal(connJson.effective_protocol, 'https');
}
console.log('[PASS] /api/connection-check: effective_protocol =', connJson.effective_protocol);

// 2. Certificate & Mobileconfig (if Lab CA is loaded)
const certRes = await call('/api/cert/info');
assert.equal(certRes.status, 200);
const certJson = JSON.parse(certRes.text);
console.log('[INFO] /api/cert/info lab_ca.configured =', certJson.lab_ca.configured);

if (certJson.lab_ca.configured) {
  assert.equal(certJson.lab_ca.ca, true);
  const headMc = await call('/api/mobileconfig/root_ca_only', { method: 'HEAD' });
  assert.equal(headMc.status, 200);
  assert.equal(headMc.headers.get('content-type'), 'application/x-apple-aspen-config');
  const getMc = await call('/api/mobileconfig/root_ca_only');
  assert.equal(getMc.status, 200);
  assert.equal(getMc.text.includes('PRIVATE KEY'), false);
  assert.equal(getMc.text.includes('<key>PayloadRemovalDisallowed</key>'), true);
  console.log('[PASS] /api/mobileconfig/root_ca_only: Content-Type & XML valid, zero private key');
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

console.log('[PASS] Error handling (400/405/413/422) & Level 3 guard verified on', baseUrl);
