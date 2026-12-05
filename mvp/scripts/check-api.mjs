#!/usr/bin/env node
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { REPO_ROOT } from '../src/config.js';
import { FIXTURE_SCENARIOS } from '../src/fixtures.js';
import { createMvpServer } from '../src/server.js';

function requestRaw(baseUrl, reqPath, { method = 'GET', headers = {}, rawBody = null } = {}) {
  return new Promise((resolve, reject) => {
    const urlObj = new URL(reqPath, baseUrl);
    const reqHeaders = { ...headers };
    if (rawBody !== null) {
      if (!reqHeaders['Content-Type']) reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(rawBody);
    }
    const req = http.request(urlObj, { method, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        resolve({ status: res.statusCode, headers: res.headers, buf, text: buf.toString('utf8') });
      });
    });
    req.on('error', reject);
    if (rawBody !== null) req.write(rawBody);
    req.end();
  });
}

function requestJson(baseUrl, reqPath, { method = 'GET', headers = {}, body = null } = {}) {
  return requestRaw(baseUrl, reqPath, {
    method,
    headers,
    rawBody: body ? JSON.stringify(body) : null,
  });
}

const refCer = path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGoldCA.cer');

// Server A: Default MVP (database=none, custom_doh=disabled, no custom DNS_SERVER_URL)
const { server: srvA } = createMvpServer({
  PORT: '0',
  HOST: '127.0.0.1',
  LAB_DOMAIN: 'lab.vuthanhluan.bond',
  LAB_CA_CERT_PATH: refCer,
});

// Server B: Missing CA path should not leak filesystem paths
const { server: srvB } = createMvpServer({
  PORT: '0',
  HOST: '127.0.0.1',
  LAB_DOMAIN: 'lab.vuthanhluan.bond',
  LAB_CA_CERT_PATH: '/internal/secret/path/missing-ca.cer',
});

await Promise.all([
  new Promise((resolve) => srvA.listen(0, '127.0.0.1', resolve)),
  new Promise((resolve) => srvB.listen(0, '127.0.0.1', resolve)),
]);

const baseUrlA = `http://127.0.0.1:${srvA.address().port}`;
const baseUrlB = `http://127.0.0.1:${srvB.address().port}`;

try {
  // 1. Health (GET & HEAD) & no DB / no custom DoH assertions
  const h = await requestJson(baseUrlA, '/health');
  assert.equal(h.status, 200);
  const hJson = JSON.parse(h.text);
  assert.equal(hJson.status, 'ok');
  assert.equal(hJson.protocol, 'http');
  assert.equal(hJson.database, 'none');
  assert.equal(hJson.custom_doh, 'disabled');
  assert.equal(hJson.lab_ca_loaded, true);

  const hHead = await requestRaw(baseUrlA, '/health', { method: 'HEAD' });
  assert.equal(hHead.status, 200);
  assert.equal(hHead.buf.length, 0);

  const hMethod = await requestRaw(baseUrlA, '/health', { method: 'POST' });
  assert.equal(hMethod.status, 405);
  assert.equal(hMethod.headers.allow, 'GET, HEAD');

  // 2. Error path redaction (Server B missing CA)
  const hB = JSON.parse((await requestJson(baseUrlB, '/health')).text);
  assert.equal(hB.lab_ca_loaded, false);
  assert.equal(hB.lab_ca_error.includes('/internal/secret/path'), false);

  // 3. Connection check & header redaction
  const conn = await requestJson(baseUrlA, '/api/connection-check', {
    headers: {
      Authorization: 'Bearer super_secret_token_value',
      Cookie: 'session=abc123',
      'X-RevenueCat-Api-Key': 'appl_secret_key',
      'X-Forwarded-Proto': 'https',
    },
  });
  assert.equal(conn.status, 200);
  const connJson = JSON.parse(conn.text);
  assert.equal(connJson.effective_protocol, 'https');
  assert.equal(connJson.direct_tls, false);
  assert.equal(connJson.sanitized_headers.authorization, '[REDACTED]');
  assert.equal(connJson.sanitized_headers.cookie, '[REDACTED]');
  assert.equal(connJson.sanitized_headers['x-revenuecat-api-key'], '[REDACTED]');

  // 4. Certificate info & DER/PEM downloads (GET & HEAD)
  const certInfo = await requestJson(baseUrlA, '/api/cert/info');
  assert.equal(certInfo.status, 200);
  const certJson = JSON.parse(certInfo.text);
  assert.equal(certJson.lab_ca.configured, true);
  assert.equal(certJson.reference_ca.private_key_present, false);

  const derHead = await requestRaw(baseUrlA, '/api/cert/lab-ca.cer?format=der', { method: 'HEAD' });
  assert.equal(derHead.status, 200);
  assert.equal(derHead.headers['content-type'], 'application/x-x509-ca-cert');
  assert.equal(derHead.buf.length, 0);

  const pemRes = await requestJson(baseUrlA, '/api/cert/lab-ca.cer?format=pem');
  assert.equal(pemRes.status, 200);
  assert.equal(pemRes.text.includes('BEGIN CERTIFICATE'), true);
  assert.equal(pemRes.text.includes('PRIVATE KEY'), false);

  // 5. Mobileconfig GET + HEAD + exact Content-Type + Removal allowed + Error handling
  const mcHead = await requestRaw(baseUrlA, '/api/mobileconfig/root_ca_only', { method: 'HEAD' });
  assert.equal(mcHead.status, 200);
  assert.equal(mcHead.headers['content-type'], 'application/x-apple-aspen-config');
  assert.equal(mcHead.buf.length, 0);

  const mcCa = await requestJson(baseUrlA, '/api/mobileconfig/root_ca_only');
  assert.equal(mcCa.status, 200);
  assert.equal(mcCa.headers['content-type'], 'application/x-apple-aspen-config');
  assert.equal(mcCa.text.includes('com.apple.security.root'), true);
  assert.equal(mcCa.text.includes('com.apple.dnsSettings.managed'), false);
  assert.equal(mcCa.text.includes('<key>PayloadRemovalDisallowed</key>\n    <false/>'), true);

  const mcDnsNoUrl = await requestJson(baseUrlA, '/api/mobileconfig/dns_only');
  assert.equal(mcDnsNoUrl.status, 400);

  const badUrlRes = await requestJson(baseUrlA, '/api/mobileconfig/%E0%A4%A');
  assert.equal(badUrlRes.status, 400);

  // 6. All 8 Gold entitlement fixture scenarios
  const fixList = await requestJson(baseUrlA, '/api/fixtures');
  assert.equal(fixList.status, 200);
  assert.equal(fixList.headers['x-lab-simulated'], 'true');
  assert.deepEqual(JSON.parse(fixList.text).scenarios, FIXTURE_SCENARIOS);

  const expectedServerAuth = {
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
    const r = await requestJson(baseUrlA, `/api/fixtures/${scenario}?uid=test_uid_01`);
    assert.equal(r.status, 200);
    assert.equal(r.headers['x-lab-simulated'], 'true');
    const body = JSON.parse(r.text);
    assert.equal(body.subscriber.app_user_id, 'test_uid_01');
    assert.equal(
      body._lab_simulation.evaluation.strict_server_gold_authorized,
      expectedServerAuth[scenario],
      `Unexpected strict_server_gold_authorized for scenario=${scenario}`,
    );
  }

  const desyncBody = JSON.parse((await requestJson(baseUrlA, '/api/fixtures/ui_server_desync')).text);
  assert.equal(desyncBody._lab_simulation.evaluation.naive_ui_gold_displayed, true);
  assert.equal(desyncBody._lab_simulation.evaluation.strict_server_gold_authorized, false);
  assert.equal(desyncBody._lab_simulation.evaluation.ui_server_desync, true);

  // 7. Malformed JSON (400), Oversized Request > 64 KiB (413), Sanitization & Level 3 Guard (422)
  const badJson = await requestRaw(baseUrlA, '/api/test-results', {
    method: 'POST',
    rawBody: '{not valid json',
  });
  assert.equal(badJson.status, 400);

  const tooBig = await requestRaw(baseUrlA, '/api/test-results', {
    method: 'POST',
    rawBody: JSON.stringify({ level: 2, status: 'PASS', pad: 'x'.repeat(70 * 1024) }),
  });
  assert.equal(tooBig.status, 413);

  const forgedLevel3 = await requestJson(baseUrlA, '/api/test-results', {
    method: 'POST',
    body: {
      level: 3,
      scenario: 'Official Locket iOS Check',
      status: 'PASS',
      evidence_source: 'lab_fixture',
      observed_behavior: 'JSON returned Gold in Lab',
    },
  });
  assert.equal(forgedLevel3.status, 422);

  const blockedLevel3 = await requestJson(baseUrlA, '/api/test-results', {
    method: 'POST',
    body: {
      level: 3,
      scenario: 'Official Locket iOS Check',
      status: 'BLOCKED',
      evidence_source: 'lab_fixture',
      observed_behavior:
        'User test@example.com presented eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig123456',
      blocker_reason: 'No developer-authorized Locket build or paid StoreKit subscription available',
      access_token: 'secret_should_be_stripped',
    },
  });
  assert.equal(blockedLevel3.status, 201);
  const stored = JSON.parse((await requestJson(baseUrlA, '/api/test-results')).text);
  assert.equal(stored.count, 1);
  assert.equal(stored.results[0].status, 'BLOCKED');
  assert.equal(stored.results[0].observed_behavior.includes('test@example.com'), false);
  assert.equal(stored.results[0].observed_behavior.includes('eyJhbGciOiJIUzI1NiJ9'), false);
  assert.equal('access_token' in stored.results[0], false);

  console.log(
    'CHECK_API: PASS (all endpoints, HEAD/400/405/413/422, 8 Gold fixtures, sanitizer, and Level 3 guard verified)',
  );
} finally {
  srvA.close();
  srvB.close();
}
