from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import get_accounts
from app.main import create_app
from app.models import has_verified_payment
from app.passwords import hash_password
from app.services.payment_service import (
    _b64url_decode,
    generate_storekit2_x5c_test_chain,
    get_or_create_sandbox_storekit_key,
    lab_public_key_der,
    sign_storekit2_sandbox_jws,
    verify_entitlement_response_signature,
)


def _build_lab_test_env(monkeypatch, *, app_env='staging'):
    monkeypatch.setenv('APP_ENV', app_env)
    monkeypatch.setenv('SUPERADMIN_EMAIL', 'admin@example.test')
    monkeypatch.setenv('SUPERADMIN_PASSWORD_HASH', hash_password('StrongAdminPass!123'))
    monkeypatch.setenv('MONGODB_URI', 'mongodb://127.0.0.1:27017')
    monkeypatch.setenv('MONGODB_DATABASE', 'locket_manager_staging')
    monkeypatch.setenv('ALLOWED_HOSTS', 'localhost,127.0.0.1,testserver')
    monkeypatch.setenv('REQUIRE_HTTPS', 'false')
    monkeypatch.setenv('SUBSCRIBER_API_TOKEN', 'lab_service_token_0123456789abcdef0123456789abcdef')
    get_settings.cache_clear()

    app = create_app()
    v1_store, v2_store, ent_store = {}, {}, {}
    tx_ledger, evt_ledger, signers = {}, {}, {}

    def _mk_col(store, key_field):
        col = AsyncMock()
        col.find_one = AsyncMock(side_effect=lambda q, *a, **kw: store.get(q.get(key_field)))
        col.update_one = AsyncMock(side_effect=lambda q, upd, **kw: store.__setitem__(
            q.get(key_field), {**store.get(q.get(key_field), {}), **upd.get('$set', {}), **upd.get('$setOnInsert', {})}
        ))
        return col

    app.state.accounts = _mk_col(v1_store, 'locket_id')
    app.state.accounts_v2 = _mk_col(v2_store, 'locket_id')
    app.state.lab_signers = _mk_col(signers, '_id')
    app.state.payment_events = _mk_col(evt_ledger, '_id')
    app.state.transactions_supported = None

    ent_col = AsyncMock()
    ent_col.find_one = AsyncMock(side_effect=lambda q, *a, **kw: (
        None if '$ne' in q.get('account_id', {}) else ent_store.get((q.get('account_id'), q.get('entitlement_key')))
    ))
    ent_col.update_one = AsyncMock(side_effect=lambda q, upd, **kw: ent_store.__setitem__(
        (q.get('account_id'), q.get('entitlement_key')), upd.get('$set', {})
    ))
    app.state.entitlements = ent_col

    tx_col = AsyncMock()
    async def _tx_upd(q, upd, **kw):
        k = q['_id']
        if k in tx_ledger and tx_ledger[k] != q['app_user_id']:
            from pymongo.errors import DuplicateKeyError
            raise DuplicateKeyError('duplicate tx')
        tx_ledger[k] = q['app_user_id']
    tx_col.update_one = AsyncMock(side_effect=_tx_upd)
    app.state.payment_transactions = tx_col
    app.dependency_overrides[get_accounts] = lambda: app.state.accounts

    return TestClient(app), app, {'Authorization': 'Bearer lab_service_token_0123456789abcdef0123456789abcdef'}


def test_lab_entitlement_verification_suite(monkeypatch):
    http, app, headers = _build_lab_test_env(monkeypatch, app_env='staging')
    uid = 'AbCdEfGhIjKlMnOpQrStUvWxYz12'
    uid_other = 'ZyXwVuTsRqPoNmLkJiHgFeDcBa98'
    chain = generate_storekit2_x5c_test_chain()
    app.state.storekit_trusted_root_ca = chain['root_cert']

    # Fetch Ed25519 Trusted Entitlements public key
    pk_res = http.get('/api/lab/entitlement-public-key').json()
    ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64url_decode(pk_res['public_key_b64url']))

    # 1. Valid StoreKit 2 x5c purchase -> Gold active + valid Ed25519 signature
    jws_ok, _ = sign_storekit2_sandbox_jws(
        chain['leaf_key'], app_user_id=uid, x5c_chain=chain['x5c'],
        transaction_id='tx_valid_1', original_transaction_id='orig_1',
    )
    r_ok = http.post('/v1/receipts', headers=headers, json={'app_user_id': uid, 'jws_transaction': jws_ok})
    assert r_ok.status_code == 200
    ts_ms = int(r_ok.headers['x-revenuecat-request-time'])
    assert verify_entitlement_response_signature(ed_pub, r_ok.content, ts_ms, r_ok.headers['x-revenuecat-signature']) is True
    assert 'Gold' in r_ok.json()['subscriber']['entitlements']

    # 2. Tampered CustomerInfo JSON (MITM simulation) & stale replay -> Ed25519 verification fails
    tampered = json.loads(r_ok.content)
    tampered['subscriber']['entitlements']['Gold']['expires_date'] = '2099-12-31T23:59:59Z'
    tampered_bytes = json.dumps(tampered, separators=(',', ':')).encode('utf-8')
    assert verify_entitlement_response_signature(ed_pub, tampered_bytes, ts_ms, r_ok.headers['x-revenuecat-signature']) is False
    assert verify_entitlement_response_signature(
        ed_pub, r_ok.content, ts_ms, r_ok.headers['x-revenuecat-signature'], now_ms=ts_ms + 301_000
    ) is False

    from scripts.lab_test_client import load_pinned_ed25519_public_key, verify_pinned_entitlement_response
    pinned_pub, pinned_kid = load_pinned_ed25519_public_key(pk_res['public_key_b64url'])
    assert pinned_kid == pk_res['key_id'] == r_ok.headers['x-revenuecat-key-id']
    ok_cli, reason_cli, _ = verify_pinned_entitlement_response(
        account_id=uid, status_code=r_ok.status_code, headers=dict(r_ok.headers),
        raw_body=r_ok.content, pinned_key=pinned_pub, pinned_key_id=pinned_kid,
    )
    assert ok_cli is True and reason_cli == 'ok'
    bad_cli, reason_bad, _ = verify_pinned_entitlement_response(
        account_id=uid_other, status_code=r_ok.status_code, headers=dict(r_ok.headers),
        raw_body=r_ok.content, pinned_key=pinned_pub, pinned_key_id=pinned_kid,
    )
    assert bad_cli is False and reason_bad == 'account_id_mismatch'

    # 3. Backend rejects unverified/missing account on feature & customize endpoints
    assert http.get(f'/api/lab/accounts/{uid_other}/features', headers=headers).json()['gold']['enabled'] is False
    assert http.post('/api/gold/customize', headers=headers, json={'username': uid_other, 'frame_id': 'frame_royal_gold'}).status_code == 404

    # 4. UID mismatch between JWS and request -> 422
    assert http.post('/v1/receipts', headers=headers, json={'app_user_id': uid_other, 'jws_transaction': jws_ok}).status_code == 422

    # 5. Replay same transactionId for another UID -> 409 Conflict
    jws_theft, _ = sign_storekit2_sandbox_jws(
        chain['leaf_key'], app_user_id=uid_other, x5c_chain=chain['x5c'],
        transaction_id='tx_valid_1', original_transaction_id='orig_1',
    )
    assert http.post('/v1/receipts', headers=headers, json={'app_user_id': uid_other, 'jws_transaction': jws_theft}).status_code == 409

    # 6. Duplicate receipt for same UID -> idempotent 200
    assert http.post('/v1/receipts', headers=headers, json={'app_user_id': uid, 'jws_transaction': jws_ok, 'is_restore': True}).status_code == 200

    # 7. Expired subscription -> status expired, empty entitlements
    now = datetime.now(timezone.utc)
    jws_exp, _ = sign_storekit2_sandbox_jws(
        chain['leaf_key'], app_user_id=uid, x5c_chain=chain['x5c'],
        transaction_id='tx_exp_1', original_transaction_id='orig_1',
        purchase_date=now - timedelta(days=40), expires_date=now - timedelta(days=1),
    )
    r_exp = http.post('/v1/receipts', headers=headers, json={'app_user_id': uid, 'jws_transaction': jws_exp})
    assert r_exp.status_code == 200
    assert r_exp.headers['x-lab-entitlement-state'] == 'expired'
    assert r_exp.json()['subscriber']['entitlements'] == {}

    # 8. Invalid JWS signature -> 422
    parts = jws_ok.split('.')
    bad_jws = f'{parts[0]}.{parts[1]}.' + ('A' * len(parts[2]))
    assert http.post('/v1/receipts', headers=headers, json={'app_user_id': uid, 'jws_transaction': bad_jws}).status_code == 422

    # 9. Lab simulated JWS rejected in production
    monkeypatch.setenv('APP_ENV', 'production')
    get_settings.cache_clear()
    assert has_verified_payment({
        'grant_basis': 'verified_payment',
        'store_transaction_id': 'lab-123',
        'payment_trust_anchor': 'lab_internal_sandbox_key',
        'payment_trust_level': 'lab_simulated_jws',
    }) is False
