/**
 * Minimal Apple .mobileconfig generator for authorized Research Lab testing.
 * Supports three modes:
 * - `root_ca_only`: installs only the public Lab Root CA (`com.apple.security.root`).
 * - `dns_only`: configures encrypted DNS strictly for allowed Lab domains (`com.apple.dnsSettings.managed`).
 * - `root_ca_and_dns`: combines both payloads for scoped Lab testing.
 *
 * NEVER embeds private keys and NEVER targets blocked third-party production domains.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { assertLabDomainAllowed } from './config.js';

export const PROFILE_MODES = Object.freeze(['root_ca_only', 'dns_only', 'root_ca_and_dns']);

function escapeXml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function wrapBase64(b64, width = 72) {
  const lines = [];
  for (let i = 0; i < b64.length; i += width) {
    lines.push(b64.slice(i, i + width));
  }
  return lines.join('\n          ');
}

export function loadAndValidatePublicCaCert(certPath) {
  if (!certPath) {
    throw new Error('LAB_CA_CERT_PATH is not configured.');
  }
  const raw = fs.readFileSync(certPath);
  const text = raw.toString('utf8');
  if (/PRIVATE KEY/i.test(text)) {
    throw new Error('Refusing certificate input containing a private key.');
  }
  const cert = new crypto.X509Certificate(raw);
  if (!cert.ca) {
    throw new Error('Certificate is not a CA certificate (BasicConstraints CA:TRUE required).');
  }
  const now = Date.now();
  if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) {
    throw new Error('CA certificate is expired or not yet valid.');
  }
  const selfSigned = cert.verify(cert.publicKey);
  if (!selfSigned) {
    throw new Error('Root CA certificate must be self-signed.');
  }
  const der = cert.raw;
  const derHex = der.toString('hex');
  const hasKeyUsage = derHex.includes('0603551d0f');
  const hasNameConstraints = derHex.includes('0603551d1e');
  const keyDetails = cert.publicKey.asymmetricKeyDetails || {};
  const normalizedKeyDetails = {
    ...keyDetails,
    ...(keyDetails.publicExponent !== undefined
      ? { publicExponent: String(keyDetails.publicExponent) }
      : {}),
  };
  return {
    cert,
    der,
    pem: cert.toString(),
    base64: der.toString('base64'),
    metadata: {
      subject: cert.subject,
      issuer: cert.issuer,
      serialNumber: cert.serialNumber,
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      ca: cert.ca,
      hasKeyUsage,
      hasNameConstraints,
      keyUsage: cert.keyUsage || [],
      sha256Fingerprint: cert.fingerprint256,
      publicKeyType: cert.publicKey.asymmetricKeyType,
      publicKeyDetails: normalizedKeyDetails,
      selfSigned,
      sizeBytes: der.length,
    },
  };
}

function buildRootCaPayloadXml(certBase64, labDomain) {
  const uuid = crypto.randomUUID().toUpperCase();
  return `      <dict>
        <key>PayloadType</key>
        <string>com.apple.security.root</string>
        <key>PayloadIdentifier</key>
        <string>bond.vuthanhluan.lab.ca</string>
        <key>PayloadUUID</key>
        <string>${uuid}</string>
        <key>PayloadVersion</key>
        <integer>1</integer>
        <key>PayloadDisplayName</key>
        <string>Research Lab Root CA (${escapeXml(labDomain)})</string>
        <key>PayloadCertificateFileName</key>
        <string>lab-root-ca.cer</string>
        <key>PayloadContent</key>
        <data>
          ${wrapBase64(certBase64)}
        </data>
      </dict>`;
}

function buildDnsPayloadXml(dnsServerUrl, allowedDomains) {
  const uuid = crypto.randomUUID().toUpperCase();
  const safeDomains = allowedDomains.map(assertLabDomainAllowed);
  const parsed = new URL(dnsServerUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('DNS ServerURL must use https://');
  }
  assertLabDomainAllowed(parsed.hostname);

  const domainEntries = safeDomains
    .map((d) => `            <string>${escapeXml(d)}</string>`)
    .join('\n');

  return `      <dict>
        <key>PayloadType</key>
        <string>com.apple.dnsSettings.managed</string>
        <key>PayloadIdentifier</key>
        <string>bond.vuthanhluan.lab.dns</string>
        <key>PayloadUUID</key>
        <string>${uuid}</string>
        <key>PayloadVersion</key>
        <integer>1</integer>
        <key>PayloadDisplayName</key>
        <string>Research Lab DNS Scope</string>
        <key>DNSSettings</key>
        <dict>
          <key>DNSProtocol</key>
          <string>HTTPS</string>
          <key>ServerURL</key>
          <string>${escapeXml(dnsServerUrl)}</string>
          <key>SupplementalMatchDomains</key>
          <array>
${domainEntries}
          </array>
        </dict>
      </dict>`;
}

export function generateLabMobileconfig({ mode, config, caInfo = null }) {
  if (!PROFILE_MODES.includes(mode)) {
    throw new Error(`Unsupported mobileconfig mode "${mode}". Allowed: ${PROFILE_MODES.join(', ')}`);
  }

  const payloads = [];
  if (mode === 'root_ca_only' || mode === 'root_ca_and_dns') {
    if (!caInfo) {
      throw new Error(`Mode "${mode}" requires an initialized Lab Root CA (LAB_CA_CERT_PATH).`);
    }
    payloads.push(buildRootCaPayloadXml(caInfo.base64, config.labDomain));
  }

  if (mode === 'dns_only' || mode === 'root_ca_and_dns') {
    if (!config.dnsServerUrl) {
      throw new Error(
        `Mode "${mode}" requires DNS_SERVER_URL to be explicitly configured (custom DoH is disabled by default in MVP).`,
      );
    }
    payloads.push(buildDnsPayloadXml(config.dnsServerUrl, config.allowedLabDomains));
  }

  const rootUuid = crypto.randomUUID().toUpperCase();
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>PayloadDisplayName</key>
    <string>Locket Security Research Lab (${escapeXml(mode)})</string>
    <key>PayloadDescription</key>
    <string>Scoped research profile for ${escapeXml(config.labDomain)}. Does not intercept third-party production domains.</string>
    <key>PayloadIdentifier</key>
    <string>bond.vuthanhluan.lab.profile.${escapeXml(mode)}</string>
    <key>PayloadOrganization</key>
    <string>Security Research Lab</string>
    <key>PayloadScope</key>
    <string>System</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>${rootUuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadContent</key>
    <array>
${payloads.join('\n')}
    </array>
  </dict>
</plist>
`;
}
