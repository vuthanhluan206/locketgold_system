/**
 * Runtime configuration and strict Lab domain boundary enforcement.
 * Refuses to impersonate third-party production domains (RevenueCat, Locket, Firebase, Nimbus, Apple).
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const MVP_ROOT = path.resolve(__dirname, '..');
export const REPO_ROOT = path.resolve(MVP_ROOT, '..');

export const BLOCKED_THIRD_PARTY_DOMAINS = Object.freeze([
  'api.revenuecat.com',
  'revenuecat.com',
  'api.locketcamera.com',
  'locketcamera.com',
  'locket.camera',
  'locket.cam',
  'firebaseremoteconfig.googleapis.com',
  'firebaseremoteconfigrealtime.googleapis.com',
  'firebaselogging.googleapis.com',
  'googleapis.com',
  'adsbynimbus.com',
  'dns.nodns.vn',
  'nodns.vn',
  'apple.com',
]);

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function normalizeDomain(domain) {
  return String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
}

export function isBlockedThirdPartyDomain(domain) {
  const clean = normalizeDomain(domain);
  if (!clean) return false;
  return BLOCKED_THIRD_PARTY_DOMAINS.some(
    (blocked) => clean === blocked || clean.endsWith(`.${blocked}`),
  );
}

export function assertLabDomainAllowed(domain) {
  const clean = normalizeDomain(domain);
  if (!DOMAIN_RE.test(clean)) {
    throw new Error(`Invalid hostname "${domain}"`);
  }
  if (isBlockedThirdPartyDomain(clean)) {
    throw new Error(
      `Refused blocked third-party production domain "${clean}" — Lab must stay within owned domains.`,
    );
  }
  return clean;
}

export function loadConfig(overrides = {}) {
  const env = { ...process.env, ...overrides };
  const labDomain = assertLabDomainAllowed(env.LAB_DOMAIN || 'mock.lab.vuthanhluan.bond');
  const rawAllowed = env.ALLOWED_LAB_DOMAINS
    ? String(env.ALLOWED_LAB_DOMAINS).split(',').map((s) => s.trim()).filter(Boolean)
    : [labDomain];
  const allowedLabDomains = [...new Set(rawAllowed.map(assertLabDomainAllowed))];

  const dnsServerUrl = (env.DNS_SERVER_URL || '').trim();
  if (dnsServerUrl) {
    let parsed;
    try {
      parsed = new URL(dnsServerUrl);
    } catch {
      throw new Error(`Invalid DNS_SERVER_URL "${dnsServerUrl}"`);
    }
    if (parsed.protocol !== 'https:') {
      throw new Error('DNS_SERVER_URL must use https://');
    }
    assertLabDomainAllowed(parsed.hostname);
  }

  const authorizedStagingUrl = (env.AUTHORIZED_STAGING_URL || '').trim();
  if (authorizedStagingUrl) {
    let parsedStaging;
    try {
      parsedStaging = new URL(authorizedStagingUrl);
    } catch {
      throw new Error(`Invalid AUTHORIZED_STAGING_URL "${authorizedStagingUrl}"`);
    }
    if (parsedStaging.protocol !== 'https:') {
      throw new Error('AUTHORIZED_STAGING_URL must use https://');
    }
    assertLabDomainAllowed(parsedStaging.hostname);
  }

  return Object.freeze({
    port: Number(env.PORT || 8080),
    host: env.HOST || '0.0.0.0',
    labDomain,
    allowedLabDomains,
    httpsCertPath: (env.HTTPS_CERT_PATH || '').trim(),
    httpsKeyPath: (env.HTTPS_KEY_PATH || '').trim(),
    labCaCertPath: (env.LAB_CA_CERT_PATH || '').trim(),
    dnsServerUrl,
    authorizedStagingUrl,
    logLevel: (env.LOG_LEVEL || 'info').toLowerCase(),
    referenceCaPath: (
      env.REFERENCE_CA_PATH ||
      path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGoldCA.cer')
    ).trim(),
    referenceMobileconfigPath: (
      env.REFERENCE_MOBILECONFIG_PATH ||
      path.join(REPO_ROOT, 'Tai_lieu_thiet_ke', 'LocketGold-Installer', 'LocketGold.mobileconfig')
    ).trim(),
  });
}
