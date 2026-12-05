#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT, assertLabDomainAllowed, loadConfig } from '../src/config.js';
import { generateLabMobileconfig, loadAndValidatePublicCaCert } from '../src/mobileconfig.js';

function extractPlistRequiredStrings(xmlText) {
  const domainBlock = xmlText.match(/<key>SupplementalMatchDomains<\/key>\s*<array>([\s\S]*?)<\/array>/);
  const domains = domainBlock
    ? [...domainBlock[1].matchAll(/<string>([^<]+)<\/string>/g)].map((m) => m[1].trim())
    : [];
  const serverUrlMatch = xmlText.match(/<key>ServerURL<\/key>\s*<string>([^<]+)<\/string>/);
  const dnsProtocolMatch = xmlText.match(/<key>DNSProtocol<\/key>\s*<string>([^<]+)<\/string>/);
  const removalMatch = xmlText.match(/<key>PayloadRemovalDisallowed<\/key>\s*<(true|false)\s*\/>/);
  const uuids = [...xmlText.matchAll(/<key>PayloadUUID<\/key>\s*<string>([^<]+)<\/string>/g)].map((m) => m[1].trim());
  const payloadTypes = [...xmlText.matchAll(/<key>PayloadType<\/key>\s*<string>([^<]+)<\/string>/g)].map((m) => m[1].trim());
  const payloadIds = [...xmlText.matchAll(/<key>PayloadIdentifier<\/key>\s*<string>([^<]+)<\/string>/g)].map((m) => m[1].trim());
  return {
    isXmlHeader: xmlText.startsWith('<?xml'),
    hasPlistRoot: xmlText.includes('<plist version="1.0">') && xmlText.includes('</plist>'),
    hasPrivateKey: /PRIVATE KEY/i.test(xmlText),
    removalDisallowed: removalMatch ? removalMatch[1] === 'true' : null,
    payloadTypes,
    payloadIds,
    uuids,
    uniqueUuids: new Set(uuids).size === uuids.length,
    dnsProtocol: dnsProtocolMatch ? dnsProtocolMatch[1].trim() : null,
    serverUrl: serverUrlMatch ? serverUrlMatch[1].trim() : null,
    supplementalMatchDomains: domains,
  };
}

console.log('=== [1] PHÂN TÍCH FILE MOBILECONFIG TRONG TÀI LIỆU GỐC ===');
const refFiles = [
  path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGold.mobileconfig'),
  path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGold_Unlocked_XML.mobileconfig'),
  path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'amlongtruc-source', 'LocketGold_Clean_Unlocked.mobileconfig'),
];

for (const filePath of refFiles) {
  const xml = fs.readFileSync(filePath, 'utf8');
  const parsed = extractPlistRequiredStrings(xml);
  assert.equal(parsed.isXmlHeader, true);
  assert.equal(parsed.hasPlistRoot, true);
  assert.equal(parsed.hasPrivateKey, false);
  assert.equal(parsed.removalDisallowed, false);
  assert.equal(parsed.uniqueUuids, true);
  assert.deepEqual(parsed.payloadTypes, [
    'Configuration',
    'com.apple.security.root',
    'com.apple.dnsSettings.managed',
  ]);
  assert.equal(parsed.dnsProtocol, 'HTTPS');
  assert.equal(parsed.serverUrl, 'https://dns.nodns.vn/dns-query');
  assert.equal(parsed.supplementalMatchDomains.length, 7);
  console.log(path.relative(REPO_ROOT, filePath), JSON.stringify(parsed, null, 2));
}

console.log('=== [2] KIỂM TRA 3 CHẾ ĐỘ MOBILECONFIG DO MVP TẠO (PHẠM VI LAB) ===');
const refCer = path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGoldCA.cer');
const caInfo = loadAndValidatePublicCaCert(refCer);
const cfg = loadConfig({
  LAB_DOMAIN: 'mock.lab.vuthanhluan.bond',
  ALLOWED_LAB_DOMAINS: 'mock.lab.vuthanhluan.bond',
  DNS_SERVER_URL: 'https://mock.lab.vuthanhluan.bond/dns-query',
});

for (const mode of ['root_ca_only', 'dns_only', 'root_ca_and_dns']) {
  const xml = generateLabMobileconfig({ mode, config: cfg, caInfo });
  const parsed = extractPlistRequiredStrings(xml);
  assert.equal(parsed.isXmlHeader, true);
  assert.equal(parsed.hasPlistRoot, true);
  assert.equal(parsed.hasPrivateKey, false);
  assert.equal(parsed.removalDisallowed, false, 'Profile MUST allow removal on iPhone');
  assert.equal(parsed.uniqueUuids, true);
  for (const dom of parsed.supplementalMatchDomains) {
    assertLabDomainAllowed(dom);
  }
  console.log(`MVP mode=${mode}:`, JSON.stringify(parsed, null, 2));
}

assert.throws(() => assertLabDomainAllowed('api.revenuecat.com'), /Refused blocked third-party/);
assert.throws(() => assertLabDomainAllowed('dns.nodns.vn'), /Refused blocked third-party/);

console.log('CHECK_PLIST: PASS');
