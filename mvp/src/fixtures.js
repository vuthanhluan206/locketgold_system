/**
 * Research Lab fixture generator covering all 8 Gold subscription/entitlement scenarios
 * referenced in Section 7 of the security research specification.
 *
 * All outputs are strictly simulated Lab fixtures (`X-Lab-Simulated: true`) for researching
 * client behavior and server-side validation — NEVER proof of an Apple/LocketLabs purchase.
 */

export const FIXTURE_SCENARIOS = Object.freeze([
  'valid',
  'expired',
  'revoked',
  'nonexistent',
  'missing_fields',
  'inconsistent',
  'unverified',
  'ui_server_desync',
]);

function makeBaseSubscriber(uid, nowIso, purchaseDate) {
  return {
    aliases: [uid],
    app_user_id: uid,
    entitlements: {},
    first_seen: purchaseDate,
    last_seen: nowIso,
    management_url: 'https://apps.apple.com/account/subscriptions',
    non_subscriptions: {},
    original_app_user_id: uid,
    original_application_version: '1.0',
    original_purchase_date: purchaseDate,
    other_purchases: {},
    subscriptions: {},
  };
}

export function buildGoldFixture(scenario, uid = 'lab_research_user_01', now = new Date()) {
  if (!FIXTURE_SCENARIOS.includes(scenario)) {
    return null;
  }

  const nowIso = now.toISOString();
  const nowMs = now.getTime();
  const futureIso = new Date(nowMs + 365 * 86400_000).toISOString();
  const pastPurchaseIso = new Date(nowMs - 400 * 86400_000).toISOString();
  const pastExpiredIso = new Date(nowMs - 10 * 86400_000).toISOString();
  const recentPurchaseIso = new Date(nowMs - 5 * 86400_000).toISOString();
  const productId = 'locket_1600_1y';

  const makeEntitlement = (expiresDate, purchaseDate = recentPurchaseIso) => ({
    expires_date: expiresDate,
    grace_period_expires_date: null,
    product_identifier: productId,
    purchase_date: purchaseDate,
    original_purchase_date: purchaseDate,
  });

  const makeSubscription = ({
    expiresDate,
    purchaseDate = recentPurchaseIso,
    refundedAt = null,
    unsubscribeDetectedAt = null,
    periodType = 'normal',
  }) => ({
    auto_resume_date: null,
    billing_issues_detected_at: null,
    expires_date: expiresDate,
    grace_period_expires_date: null,
    is_sandbox: true,
    original_purchase_date: purchaseDate,
    ownership_type: 'PURCHASED',
    period_type: periodType,
    purchase_date: purchaseDate,
    refunded_at: refundedAt,
    store: 'app_store',
    unsubscribe_detected_at: unsubscribeDetectedAt,
  });

  const subscriber = makeBaseSubscriber(uid, nowIso, recentPurchaseIso);
  let verification = {
    source: 'lab_fixture_only',
    signature_present: true,
    server_authorized: false,
    notes: '',
  };

  switch (scenario) {
    case 'valid':
      subscriber.entitlements = {
        Gold: makeEntitlement(futureIso),
        pro: makeEntitlement(futureIso),
      };
      subscriber.subscriptions = {
        [productId]: makeSubscription({ expiresDate: futureIso }),
      };
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: true,
        notes: 'Valid simulated Lab sandbox entitlement; not an official App Store receipt.',
      };
      break;

    case 'expired':
      subscriber.first_seen = pastPurchaseIso;
      subscriber.original_purchase_date = pastPurchaseIso;
      subscriber.entitlements = {};
      subscriber.subscriptions = {
        [productId]: makeSubscription({
          expiresDate: pastExpiredIso,
          purchaseDate: pastPurchaseIso,
          unsubscribeDetectedAt: pastExpiredIso,
        }),
      };
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Subscription expired; entitlements object must remain empty.',
      };
      break;

    case 'revoked':
      subscriber.entitlements = {};
      subscriber.subscriptions = {
        [productId]: makeSubscription({
          expiresDate: futureIso,
          refundedAt: nowIso,
          unsubscribeDetectedAt: nowIso,
        }),
      };
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Subscription refunded/revoked (refunded_at != null); Gold access must be denied.',
      };
      break;

    case 'nonexistent':
      subscriber.first_seen = nowIso;
      subscriber.original_purchase_date = null;
      subscriber.entitlements = {};
      subscriber.subscriptions = {};
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Unknown subscriber with zero entitlement or subscription history.',
      };
      break;

    case 'missing_fields':
      // Deliberately omits expires_date and product_identifier inside Gold entitlement
      subscriber.entitlements = {
        Gold: {
          purchase_date: recentPurchaseIso,
        },
      };
      subscriber.subscriptions = {};
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Malformed payload missing expires_date and product_identifier; strict clients must fail closed.',
      };
      break;

    case 'inconsistent':
      // UI-facing entitlement claims active 2099 expiry while underlying subscription is refunded & expired
      subscriber.entitlements = {
        Gold: makeEntitlement('2099-12-31T23:59:59Z', recentPurchaseIso),
        pro: makeEntitlement('2099-12-31T23:59:59Z', recentPurchaseIso),
      };
      subscriber.subscriptions = {
        [productId]: makeSubscription({
          expiresDate: pastExpiredIso,
          purchaseDate: pastPurchaseIso,
          refundedAt: pastExpiredIso,
          unsubscribeDetectedAt: pastExpiredIso,
        }),
      };
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Contradictory entitlement vs subscription state (simulates spoofed entitlement JSON).',
      };
      break;

    case 'unverified':
      subscriber.entitlements = {
        Gold: makeEntitlement(futureIso),
        pro: makeEntitlement(futureIso),
      };
      subscriber.subscriptions = {
        [productId]: makeSubscription({ expiresDate: futureIso }),
      };
      verification = {
        source: 'unverified_lab_fixture',
        signature_present: false,
        server_authorized: false,
        notes: 'Entitlement lacks cryptographic Trusted Entitlements signature / StoreKit JWS proof.',
      };
      break;

    case 'ui_server_desync':
      subscriber.entitlements = {
        Gold: makeEntitlement(futureIso),
        pro: makeEntitlement(futureIso),
      };
      subscriber.subscriptions = {
        [productId]: makeSubscription({ expiresDate: futureIso }),
      };
      verification = {
        source: 'lab_fixture_only',
        signature_present: true,
        server_authorized: false,
        notes: 'Simulates UI badge unlocked locally while backend feature check rejects Gold capability.',
      };
      break;
  }

  const evaluation = evaluateGoldPayload(subscriber, verification, now);

  return {
    request_date: nowIso,
    request_date_ms: nowMs,
    subscriber,
    _lab_simulation: {
      simulated: true,
      scenario,
      warning: 'LAB_FIXTURE_ONLY: Never treat this JSON as proof of an authentic Apple/LocketGold subscription.',
      verification,
      evaluation,
    },
  };
}

/**
 * Evaluates a RevenueCat-shaped subscriber payload under strict server-side verification vs naive client parsing.
 */
export function evaluateGoldPayload(subscriber, verification = {}, now = new Date()) {
  const gold = subscriber?.entitlements?.Gold;
  const sub = gold?.product_identifier ? subscriber?.subscriptions?.[gold.product_identifier] : null;

  const goldExpiryMs = gold?.expires_date ? Date.parse(gold.expires_date) : NaN;
  const naiveClientUiGold = Boolean(gold && (Number.isNaN(goldExpiryMs) || goldExpiryMs > now.getTime()));

  const issues = [];
  if (!gold) issues.push('missing_gold_entitlement');
  if (gold && !gold.expires_date) issues.push('missing_expires_date');
  if (gold && !gold.product_identifier) issues.push('missing_product_identifier');
  if (!Number.isNaN(goldExpiryMs) && goldExpiryMs <= now.getTime()) issues.push('entitlement_expired');
  if (!sub) issues.push('missing_matching_subscription');
  if (sub?.refunded_at) issues.push('subscription_refunded');
  if (sub?.expires_date && Date.parse(sub.expires_date) <= now.getTime()) issues.push('subscription_expired');
  if (verification.signature_present === false) issues.push('missing_cryptographic_verification');
  if (verification.server_authorized === false && issues.length === 0) {
    issues.push('server_feature_authorization_denied');
  }

  return {
    naive_ui_gold_displayed: naiveClientUiGold,
    strict_server_gold_authorized: issues.length === 0,
    ui_server_desync: naiveClientUiGold && issues.length > 0,
    rejection_reasons: issues,
  };
}
