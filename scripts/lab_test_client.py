"""
Controlled Research Lab Test Client for LocketGold Entitlement & HTTPS Inspection.
Connects to the Research Lab endpoint (either over HTTP/HTTPS or an explicit Lab Root CA trust bundle),
queries `/api/lab/subscribers/<account_id>`, verifies pinned Ed25519 Trusted Entitlements signature,
timestamp freshness (+/- 300s), key_id, and CustomerInfo payload binding, and prints a formatted report.

Usage:
  python -m scripts.lab_test_client \
    --url https://locketgold.vuthanhluan.bond \
    --account-id 4Vee1rBLoJN9TDjql9xPzDEuf5D2 \
    --token lkg_dev_... \
    --ed25519-public-key <PINNED_B64URL_OR_PEM_PATH>
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import httpx


def _b64url_decode(segment: str) -> bytes:
    clean = segment.strip()
    return base64.urlsafe_b64decode(clean + ('=' * (-len(clean) % 4)))


def load_pinned_ed25519_public_key(key_spec: str) -> tuple[ed25519.Ed25519PublicKey, str]:
    """Load a pinned Ed25519 public key from a PEM file path or raw base64url string."""
    spec = (key_spec or '').strip()
    if not spec:
        raise ValueError('A pinned Ed25519 public key (--ed25519-public-key or LAB_ENTITLEMENT_PUBLIC_KEY) is required')
    if '-----BEGIN PUBLIC KEY' in spec:
        pub = serialization.load_pem_public_key(spec.replace('\\n', '\n').encode('utf-8'))
    elif Path(spec).is_file():
        pub = serialization.load_pem_public_key(Path(spec).read_bytes())
    else:
        raw = _b64url_decode(spec)
        if len(raw) != 32:
            raise ValueError('Pinned raw Ed25519 public key must be 32 bytes')
        pub = ed25519.Ed25519PublicKey.from_public_bytes(raw)
    if not isinstance(pub, ed25519.Ed25519PublicKey):
        raise ValueError('Pinned key is not an Ed25519 public key')
    raw_pub = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pub, hashlib.sha256(raw_pub).hexdigest()[:16]


def verify_pinned_entitlement_response(
    *,
    account_id: str,
    status_code: int,
    headers: dict[str, str],
    raw_body: bytes,
    pinned_key: ed25519.Ed25519PublicKey,
    pinned_key_id: str,
    max_age_seconds: int = 300,
    now_ms: int | None = None,
) -> tuple[bool, str, dict]:
    """
    Validate HTTP status, JSON schema binding, key_id, timestamp freshness, and Ed25519 signature.
    Returns `(is_valid, reason, parsed_json)`. Fails closed on any mismatch.
    """
    if status_code != 200:
        return False, f'http_status_{status_code}', {}
    try:
        payload = json.loads(raw_body.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, 'invalid_json', {}
    if not isinstance(payload, dict) or not isinstance(payload.get('subscriber'), dict):
        return False, 'invalid_customer_info_schema', {}

    lower_hdrs = {k.lower(): v for k, v in headers.items()}
    sig = (lower_hdrs.get('x-revenuecat-signature') or '').strip()
    ts_raw = (lower_hdrs.get('x-revenuecat-request-time') or '').strip()
    kid = (lower_hdrs.get('x-revenuecat-key-id') or '').strip()

    if not sig or not ts_raw.isdigit():
        return False, 'missing_signature_or_timestamp', payload
    if kid != pinned_key_id:
        return False, f'key_id_mismatch:{kid}!={pinned_key_id}', payload

    ts_ms = int(ts_raw)
    if payload.get('request_date_ms') != ts_ms:
        return False, 'timestamp_body_mismatch', payload
    cur_ms = now_ms if now_ms is not None else int(datetime.now(timezone.utc).timestamp() * 1000)
    if abs(cur_ms - ts_ms) > max_age_seconds * 1000:
        return False, 'stale_or_future_timestamp', payload

    sub = payload['subscriber']
    if sub.get('app_user_id') != account_id or sub.get('original_app_user_id') != account_id:
        return False, 'account_id_mismatch', payload

    try:
        pinned_key.verify(_b64url_decode(sig), f'{ts_ms}:'.encode('ascii') + raw_body)
    except Exception:
        return False, 'invalid_ed25519_signature', payload
    return True, 'ok', payload


def format_entitlement_report(account_id: str, status_code: int, headers: dict, payload: dict) -> dict:
    """Parse a Research Lab response and extract the verified entitlement status for display."""
    sub = payload.get('subscriber', {}) if isinstance(payload, dict) else {}
    entitlements = sub.get('entitlements', {}) if isinstance(sub, dict) else {}
    gold = entitlements.get('Gold') if isinstance(entitlements, dict) else None
    lower_hdrs = {k.lower(): v for k, v in headers.items()}
    lab_status = lower_hdrs.get('x-lab-entitlement-status', 'unknown')
    lab_state = lower_hdrs.get('x-lab-entitlement-state', 'unknown')

    return {
        'account_id': account_id,
        'http_status': status_code,
        'lab_entitlement_status': lab_status,
        'lab_entitlement_state': lab_state,
        'gold_active': bool(gold and isinstance(gold, dict) and gold.get('expires_date')),
        'product_identifier': gold.get('product_identifier') if isinstance(gold, dict) else None,
        'expires_date': gold.get('expires_date') if isinstance(gold, dict) else None,
        'raw_entitlements': entitlements,
        'scope_disclaimer': 'SIMULATED_LAB_ENTITLEMENT_ONLY (Not an official Locket or App Store purchase verification)',
    }


def run_client(
    base_url: str,
    account_id: str,
    token: str,
    ca_cert_path: str | None = None,
    ed25519_public_key: str | None = None,
) -> dict:
    key_spec = ed25519_public_key or os.environ.get('LAB_ENTITLEMENT_PUBLIC_KEY', '')
    pinned_key, pinned_kid = load_pinned_ed25519_public_key(key_spec)
    verify = ca_cert_path if ca_cert_path else True
    headers = {'Authorization': f'Bearer {token}', 'User-Agent': 'LocketGoldLabTestClient/3.1'}
    with httpx.Client(base_url=base_url.rstrip('/'), verify=verify, timeout=10.0) as client:
        resp = client.get(f'/api/lab/subscribers/{account_id}', headers=headers)
        sig_valid, reason, data = verify_pinned_entitlement_response(
            account_id=account_id,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            raw_body=resp.content,
            pinned_key=pinned_key,
            pinned_key_id=pinned_kid,
        )
        report = format_entitlement_report(account_id, resp.status_code, dict(resp.headers), data)
        report['ed25519_signature_verified'] = sig_valid
        report['verification_reason'] = reason
        report['pinned_key_id'] = pinned_kid
        if not sig_valid:
            report['gold_active'] = False
            report['raw_entitlements'] = {}
            report['scope_disclaimer'] = f'REJECTED ({reason})'
        return report


def main():
    parser = argparse.ArgumentParser(description='LocketGold Research Lab Test Client')
    parser.add_argument('--url', default='http://127.0.0.1:8000', help='Base URL of the Research Lab')
    parser.add_argument('--account-id', required=True, help='Account ID / UID to query')
    parser.add_argument('--token', required=True, help='Device enrollment token (lkg_dev_*) or Subscriber token')
    parser.add_argument('--ca-cert', default=None, help='Optional path to Lab Root CA PEM for TLS verification')
    parser.add_argument(
        '--ed25519-public-key',
        default=None,
        help='Pinned Ed25519 public key (base64url or PEM path; or set LAB_ENTITLEMENT_PUBLIC_KEY)',
    )
    args = parser.parse_args()

    try:
        report = run_client(args.url, args.account_id, args.token, args.ca_cert, args.ed25519_public_key)
    except (ValueError, httpx.HTTPError) as exc:
        print(json.dumps({'error': str(exc), 'gold_active': False}, indent=2, ensure_ascii=False))
        sys.exit(1)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    sys.exit(0 if report['http_status'] == 200 and report['ed25519_signature_verified'] else 1)


if __name__ == '__main__':
    main()
