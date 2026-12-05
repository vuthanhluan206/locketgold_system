#!/usr/bin/env node
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { MVP_ROOT, REPO_ROOT } from '../src/config.js';
import { loadAndValidatePublicCaCert } from '../src/mobileconfig.js';

const installerDir = path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer');
const cerPath = path.join(installerDir, 'LocketGoldCA.cer');
const mobileconfigPath = path.join(installerDir, 'LocketGold.mobileconfig');
const unlockedPath = path.join(installerDir, 'LocketGold_Unlocked_XML.mobileconfig');
const amlongCerPath = path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'amlongtruc-source', 'LocketGoldCA.cer');

console.log('=== [1] KIỂM TRA CHỨNG CHỈ GỐC TÀI LIỆU (LocketGoldCA.cer) ===');
const cerBuf = fs.readFileSync(cerPath);
const x509 = new crypto.X509Certificate(cerBuf);
const hex = cerBuf.toString('hex');

const hasSha256WithRsa = hex.includes('06092a864886f70d01010b');
const hasBasicConstraints = hex.includes('0603551d13');
const hasKeyUsage = hex.includes('0603551d0f');
const amlongCerBuf = fs.readFileSync(amlongCerPath);

const report = {
  file: path.relative(REPO_ROOT, cerPath),
  size_bytes: cerBuf.length,
  subject: x509.subject.replace(/\n/g, ', '),
  issuer: x509.issuer.replace(/\n/g, ', '),
  serial_number: x509.serialNumber,
  public_key: `${x509.publicKey.asymmetricKeyType.toUpperCase()} ${x509.publicKey.asymmetricKeyDetails.modulusLength}-bit (e=${x509.publicKey.asymmetricKeyDetails.publicExponent})`,
  signature_algorithm: hasSha256WithRsa ? 'sha256WithRSAEncryption (1.2.840.113549.1.1.11)' : 'unknown',
  basic_constraints_ca: x509.ca,
  has_basic_constraints_oid: hasBasicConstraints,
  has_key_usage_extension: hasKeyUsage,
  valid_from: x509.validFrom,
  valid_to: x509.validTo,
  sha256_fingerprint: x509.fingerprint256,
  der_sha256_hex: crypto.createHash('sha256').update(cerBuf).digest('hex'),
  self_signed_signature_valid: x509.verify(x509.publicKey),
  matches_amlongtruc_cer: cerBuf.equals(amlongCerBuf),
};

assert.equal(x509.ca, true);
assert.equal(report.self_signed_signature_valid, true);
assert.equal(report.matches_amlongtruc_cer, true);

for (const cfgFile of [mobileconfigPath, unlockedPath]) {
  const xmlText = fs.readFileSync(cfgFile, 'utf8');
  const match = xmlText.match(/<data>([\s\S]*?)<\/data>/);
  assert.ok(match, `Missing <data> certificate payload in ${path.basename(cfgFile)}`);
  const embedded = Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
  assert.equal(
    cerBuf.equals(embedded),
    true,
    `Embedded CA mismatch in ${path.basename(cfgFile)}`,
  );
  report[`matches_${path.basename(cfgFile)}`] = true;
}

// Verify no private key material exists anywhere in LocketGold-Installer files
const installerFiles = fs.readdirSync(installerDir);
const privateKeyMatches = [];
for (const fname of installerFiles) {
  const fpath = path.join(installerDir, fname);
  if (!fs.statSync(fpath).isFile()) continue;
  const content = fs.readFileSync(fpath, 'utf8');
  if (/BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(content)) {
    privateKeyMatches.push(fname);
  }
}
assert.equal(privateKeyMatches.length, 0, `Unexpected private key in reference package: ${privateKeyMatches.join(', ')}`);
report.private_key_in_reference_package = false;

console.log(JSON.stringify(report, null, 2));

const customCaArg = process.argv[2] || process.env.LAB_CA_CERT_PATH;
if (customCaArg) {
  const resolved = path.isAbsolute(customCaArg) ? customCaArg : path.join(MVP_ROOT, customCaArg);
  const loaded = loadAndValidatePublicCaCert(resolved);
  console.log('=== [2] KIỂM TRA LAB CA ĐƯỢC CẤU HÌNH ===');
  console.log(JSON.stringify(loaded.metadata, null, 2));
}

console.log('CHECK_CERT: PASS');
