#!/usr/bin/env node
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';

const targetUrl = process.argv[2] || 'http://127.0.0.1:8080/health';
const caPath = process.env.LAB_CA_CERT_PATH || '';

function fetchHealth(urlStr) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const mod = parsed.protocol === 'https:' ? https : http;
    const opts = {
      method: 'GET',
      timeout: 4000,
    };
    if (parsed.protocol === 'https:' && caPath && fs.existsSync(caPath)) {
      opts.ca = fs.readFileSync(caPath);
    }
    const req = mod.request(parsed, opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({ statusCode: res.statusCode, body: Buffer.concat(chunks).toString('utf8') });
      });
    });
    req.on('timeout', () => {
      req.destroy(new Error('Health check timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

try {
  const { statusCode, body } = await fetchHealth(targetUrl);
  const parsed = JSON.parse(body);
  if (statusCode !== 200 || parsed.status !== 'ok' || parsed.database !== 'none') {
    console.error('HEALTH CHECK FAILED:', statusCode, body);
    process.exit(1);
  }
  console.log('HEALTH CHECK PASS:', JSON.stringify(parsed));
} catch (err) {
  console.error('HEALTH CHECK ERROR:', err.message);
  process.exit(1);
}
