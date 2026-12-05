/**
 * Locket Gold Security Research — Minimal Node.js MVP Server
 * Zero external npm dependencies, zero database, zero Admin UI, zero custom DoH by default.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.js';
import { FIXTURE_SCENARIOS, buildGoldFixture } from './fixtures.js';
import {
  PROFILE_MODES,
  generateLabMobileconfig,
  loadAndValidatePublicCaCert,
} from './mobileconfig.js';
import { sanitizeHeaders, sanitizeValue, writeLog } from './sanitizer.js';

const MAX_BODY_BYTES = 64 * 1024;
const MAX_TEST_RESULTS = 500;
const ALLOWED_EVIDENCE_SOURCES = new Set([
  'lab_fixture',
  'official_app_sandbox',
  'official_app_production',
]);

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendMethodNotAllowed(res, allowedMethods) {
  return sendJson(
    res,
    405,
    { error: 'Method not allowed', allowed_methods: allowedMethods },
    { Allow: allowedMethods.join(', ') },
  );
}

function formatSafeCaError(err) {
  if (!err) return null;
  if (err.code === 'ENOENT') return 'Lab CA certificate file not found';
  if (err.code === 'EACCES' || err.code === 'EPERM') return 'Lab CA certificate file is not readable';
  if (err.code === 'EISDIR') return 'Configured Lab CA path points to a directory';
  return String(err.message || 'Invalid Lab CA certificate').replace(/(?:[A-Za-z]:)?[\\/][^\s'"]+/g, '[PATH]');
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
      req.resume();
      reject(Object.assign(new Error('Request body exceeds 64 KiB limit'), { statusCode: 413 }));
      return;
    }

    const chunks = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        chunks.length = 0;
        req.resume();
        reject(Object.assign(new Error('Request body exceeds 64 KiB limit'), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Malformed JSON request body'), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function validateAndSanitizeTestResult(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'Expected JSON object payload' };
  }

  const level = Number(body.level);
  if (![1, 2, 3].includes(level)) {
    return { error: 'Field "level" must be 1 (infra/cert), 2 (lab entitlement), or 3 (official app)' };
  }

  const status = String(body.status || '').toUpperCase();
  if (!['PASS', 'FAIL', 'BLOCKED'].includes(status)) {
    return { error: 'Field "status" must be PASS, FAIL, or BLOCKED' };
  }

  const evidenceSource = String(body.evidence_source || 'lab_fixture');
  if (!ALLOWED_EVIDENCE_SOURCES.has(evidenceSource)) {
    return { error: 'Invalid "evidence_source"' };
  }

  const blockerReason = body.blocker_reason ? String(body.blocker_reason).trim() : null;
  if (level === 3 && status === 'PASS') {
    if (blockerReason) {
      return {
        error: 'Cannot record Level 3 official app PASS when blocker_reason is present; use BLOCKED.',
      };
    }
    if (!['official_app_sandbox', 'official_app_production'].includes(evidenceSource)) {
      return {
        error:
          'Level 3 acceptance guard: lab_fixture evidence CANNOT mark official app behavior as PASS.',
      };
    }
    if (!body.device_model || !body.ios_version || !body.locket_version) {
      return {
        error:
          'Level 3 official app PASS requires device_model, ios_version, and locket_version.',
      };
    }
  }

  return {
    record: sanitizeValue({
      id: crypto.randomUUID(),
      recorded_at: new Date().toISOString(),
      level,
      scenario: String(body.scenario || 'unspecified').slice(0, 128),
      status,
      evidence_source: evidenceSource,
      device_model: body.device_model ? String(body.device_model).slice(0, 64) : null,
      ios_version: body.ios_version ? String(body.ios_version).slice(0, 32) : null,
      locket_version: body.locket_version ? String(body.locket_version).slice(0, 32) : null,
      observed_behavior: String(body.observed_behavior || '').slice(0, 512),
      blocker_reason: blockerReason ? blockerReason.slice(0, 256) : null,
    }),
  };
}

export function createMvpServer(configOverrides = {}) {
  const config = loadConfig(configOverrides);
  const testResults = [];

  let labCaInfo = null;
  let labCaError = null;
  if (config.labCaCertPath) {
    try {
      labCaInfo = loadAndValidatePublicCaCert(config.labCaCertPath);
    } catch (err) {
      labCaError = formatSafeCaError(err);
    }
  }

  let refCaInfo = null;
  if (config.referenceCaPath && fs.existsSync(config.referenceCaPath)) {
    try {
      refCaInfo = loadAndValidatePublicCaCert(config.referenceCaPath);
    } catch {
      refCaInfo = null;
    }
  }

  const useDirectHttps = Boolean(config.httpsCertPath && config.httpsKeyPath);

  const handler = async (req, res) => {
    try {
      let urlObj;
      try {
        urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      } catch {
        return sendJson(res, 400, { error: 'Malformed request URL' });
      }

      const pathname = urlObj.pathname;
      const isGetOrHead = req.method === 'GET' || req.method === 'HEAD';
      writeLog(config.logLevel, 'http_request', {
        method: req.method,
        path: pathname,
        headers: sanitizeHeaders(req.headers),
      });

      if (pathname === '/health') {
        if (!isGetOrHead) return sendMethodNotAllowed(res, ['GET', 'HEAD']);
        const payload = {
          status: 'ok',
          service: 'locket-gold-security-research-mvp',
          protocol: useDirectHttps ? 'https' : 'http',
          behind_tls_proxy: req.headers['x-forwarded-proto'] === 'https',
          lab_domain: config.labDomain,
          allowed_lab_domains: config.allowedLabDomains,
          database: 'none',
          custom_doh: config.dnsServerUrl ? 'configured' : 'disabled',
          lab_ca_loaded: Boolean(labCaInfo),
          lab_ca_error: labCaError,
          reference_ca_inspected: Boolean(refCaInfo),
        };
        const body = JSON.stringify(payload, null, 2);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Content-Length': Buffer.byteLength(body),
        });
        return res.end(req.method === 'HEAD' ? undefined : body);
      }

      if (pathname === '/api/connection-check') {
        if (req.method !== 'GET') return sendMethodNotAllowed(res, ['GET']);
        const forwardedProto = req.headers['x-forwarded-proto'] || null;
        const effectiveProto = useDirectHttps || forwardedProto === 'https' ? 'https' : 'http';
        return sendJson(res, 200, {
          ok: true,
          timestamp: new Date().toISOString(),
          effective_protocol: effectiveProto,
          direct_tls: useDirectHttps,
          host: req.headers.host || null,
          tls_cipher: req.socket?.getCipher ? req.socket.getCipher() : null,
          sanitized_headers: sanitizeHeaders(req.headers),
        });
      }

      if (pathname === '/api/cert/info') {
        if (req.method !== 'GET') return sendMethodNotAllowed(res, ['GET']);
        return sendJson(res, 200, {
          lab_ca: labCaInfo
            ? { configured: true, ...labCaInfo.metadata }
            : { configured: false, error: labCaError },
          reference_ca: refCaInfo
            ? { present: true, ...refCaInfo.metadata, private_key_present: false }
            : { present: false },
        });
      }

      if (pathname === '/api/cert/lab-ca.cer') {
        if (!isGetOrHead) return sendMethodNotAllowed(res, ['GET', 'HEAD']);
        if (!labCaInfo) {
          return sendJson(res, 404, { error: labCaError || 'Lab CA certificate is not loaded.' });
        }
        const format = (urlObj.searchParams.get('format') || 'der').toLowerCase();
        if (format === 'pem') {
          res.writeHead(200, {
            'Content-Type': 'application/x-pem-file',
            'Content-Disposition': 'attachment; filename="lab-root-ca.pem"',
            'X-Content-Type-Options': 'nosniff',
            'Content-Length': Buffer.byteLength(labCaInfo.pem),
          });
          return res.end(req.method === 'HEAD' ? undefined : labCaInfo.pem);
        }
        res.writeHead(200, {
          'Content-Type': 'application/x-x509-ca-cert',
          'Content-Disposition': 'attachment; filename="lab-root-ca.cer"',
          'X-Content-Type-Options': 'nosniff',
          'Content-Length': labCaInfo.der.length,
        });
        return res.end(req.method === 'HEAD' ? undefined : labCaInfo.der);
      }

      if (pathname.startsWith('/api/mobileconfig/')) {
        if (!isGetOrHead) return sendMethodNotAllowed(res, ['GET', 'HEAD']);
        let mode;
        try {
          mode = decodeURIComponent(pathname.slice('/api/mobileconfig/'.length));
        } catch {
          return sendJson(res, 400, { error: 'Malformed URL encoding in mobileconfig mode' });
        }
        if (!PROFILE_MODES.includes(mode)) {
          return sendJson(res, 404, { error: 'Unknown mobileconfig mode', available_modes: PROFILE_MODES });
        }
        try {
          const xml = generateLabMobileconfig({ mode, config, caInfo: labCaInfo });
          res.writeHead(200, {
            'Content-Type': 'application/x-apple-aspen-config',
            'Content-Disposition': `attachment; filename="lab-${mode}.mobileconfig"`,
            'X-Content-Type-Options': 'nosniff',
            'Content-Length': Buffer.byteLength(xml),
          });
          return res.end(req.method === 'HEAD' ? undefined : xml);
        } catch (err) {
          return sendJson(res, 400, { error: err.message });
        }
      }

      if (pathname === '/api/fixtures') {
        if (req.method !== 'GET') return sendMethodNotAllowed(res, ['GET']);
        return sendJson(
          res,
          200,
          {
            simulated: true,
            notice: 'Controlled Research Lab entitlement fixtures only.',
            scenarios: FIXTURE_SCENARIOS,
          },
          { 'X-Lab-Simulated': 'true' },
        );
      }

      if (pathname.startsWith('/api/fixtures/')) {
        if (req.method !== 'GET') return sendMethodNotAllowed(res, ['GET']);
        let scenario;
        try {
          scenario = decodeURIComponent(pathname.slice('/api/fixtures/'.length));
        } catch {
          return sendJson(res, 400, { error: 'Malformed scenario encoding' });
        }
        const uid = (urlObj.searchParams.get('uid') || 'lab_research_user_01').slice(0, 64);
        const payload = buildGoldFixture(scenario, uid);
        if (!payload) {
          return sendJson(res, 404, {
            error: `Unknown fixture scenario "${scenario}"`,
            available_scenarios: FIXTURE_SCENARIOS,
          });
        }
        return sendJson(res, 200, payload, {
          'X-Lab-Simulated': 'true',
          'X-Lab-Scenario': scenario,
        });
      }

      if (pathname === '/api/test-results') {
        if (req.method === 'GET') {
          return sendJson(res, 200, {
            count: testResults.length,
            results: testResults,
          });
        }
        if (req.method === 'POST') {
          try {
            const body = await readJsonBody(req);
            const { error, record } = validateAndSanitizeTestResult(body);
            if (error) {
              return sendJson(res, 422, { error });
            }
            if (testResults.length >= MAX_TEST_RESULTS) {
              testResults.shift();
            }
            testResults.push(record);
            return sendJson(res, 201, record);
          } catch (err) {
            const statusCode = err.statusCode || 400;
            const extraHeaders = statusCode === 413 ? { Connection: 'close' } : {};
            return sendJson(res, statusCode, { error: err.message }, extraHeaders);
          }
        }
        if (req.method === 'DELETE') {
          testResults.length = 0;
          return sendJson(res, 200, { cleared: true });
        }
        return sendMethodNotAllowed(res, ['GET', 'POST', 'DELETE']);
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      writeLog('error', 'unhandled_request_error', {
        method: req.method,
        path: req.url,
        message: err?.message || 'Unexpected error',
      });
      if (!res.headersSent) {
        return sendJson(res, 500, { error: 'Internal server error' });
      }
      res.end();
    }
  };

  if (useDirectHttps) {
    const cert = fs.readFileSync(config.httpsCertPath);
    const key = fs.readFileSync(config.httpsKeyPath);
    return { server: https.createServer({ cert, key }, handler), config, protocol: 'https' };
  }
  return { server: http.createServer(handler), config, protocol: 'http' };
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isEntrypoint) {
  const { server, config, protocol } = createMvpServer();
  server.listen(config.port, config.host, () => {
    writeLog(config.logLevel, 'server_started', {
      protocol,
      host: config.host,
      port: config.port,
      lab_domain: config.labDomain,
      database: 'none',
      custom_doh: config.dnsServerUrl ? 'configured' : 'disabled',
    });
  });

  const shutdown = (signal) => {
    writeLog(config.logLevel, 'server_stopping', { signal });
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}
