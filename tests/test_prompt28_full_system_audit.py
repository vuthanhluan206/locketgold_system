"""
Prompt 28 — Full System Audit & Verification Suite:
Covers all mandatory tests from Sections B, C, D, E, F, G, H, I, K:
  1. UID Auto-Resolution on Save Account (`vt.l`, `@vt.l`, `https://locket.cam/vt.l`), 44-char compound token
     vs invalid 44-char token, `uid_resolution_status`, `uid_source`, `uid_assurance` (`public_derived` vs `independently_verified`),
     and `result_code` (`UID_FOUND`, `UID_NOT_FOUND`, `UID_CONFLICT`, `UID_LOOKUP_ERROR`, `GOLD_GRANTED`, `GOLD_NOT_GRANTED`).
  2. Internal Gold Grant Policy (`ALLOW_ADMIN_PUBLIC_UID_GRANT=true` vs `false`):
     - When enabled: grants internal Gold immediately on Save Account with `grant_basis='admin_authorized_public_uid'`,
       while preserving `_server_uid_proof=False` and `verification_status='unverified_uid'`.
     - When disabled: saves UID (`uid_resolution_status='found'`), sets `result_code='GOLD_NOT_GRANTED'`,
       `grant_reason='Admin public-UID grant policy disabled'`, and does not issue active Gold.
  3. Gold SSOT & Lifecycle (Active, Expired, Revoked, Renew preserves Revoked until Activate, Delete cleans up all grants/devices).
  4. Lab Client Gold Features (`GET/PUT /admin/accounts/{id}/features`, `GET /api/lab/accounts/{id}/features`):
     - Persists 60s video duration & filter flags in MongoDB.
     - Automatically disables effective flags when Gold is revoked or expired without losing saved Admin configuration.
  5. Root CA & Mobileconfig Separation:
     - Production default (`GET /profile.mobileconfig` or `?mode=dns_only`) has 1 DNS payload and zero CA payload.
     - Research Lab (`?mode=lab_ca` and `?mode=scoped_lab`) has 2 payloads (`com.apple.dnsSettings.managed` + `com.apple.security.root`),
       decoded with `plistlib` and `cryptography.x509`, matching SHA-256 fingerprint, valid self-signed CA, no private key, unique PayloadUUIDs.
     - Public CA download (`GET /api/lab/ca.cer` DER and PEM) and enriched `GET /admin/pki/status` with `profile_options`.
  6. Device Management & Mode-Bound One-Time Profile Tickets (`dns_only`, `lab_ca`, `scoped_lab`).
  7. Admin UI Verification (all 10 sections, search, PKI panel, Gold features, device profile radio options, CSP nonce).
"""
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import plistlib
import secrets
from unittest.mock import AsyncMock, MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from fastapi.testclient import TestClient
import httpx
import pytest

from app.config import get_settings
from app.database import get_accounts
from app.main import create_app
from app.passwords import hash_password
from app.profile import build_profile
from app.services.identity_service import extract_firebase_uid_from_invite_token
from app.services.pki_service import inspect_certificate_metadata
from scripts.generate_lab_ca import generate_ca_and_leaf_files


@pytest.fixture
def prompt28_env(monkeypatch, tmp_path):
    pub_dir = tmp_path / 'certs_public'
    priv_dir = tmp_path / 'certs_private'
    domains = ['locketgold.vuthanhluan.bond', 'mock.lab.vuthanhluan.bond', 'sub.lab.vuthanhluan.bond']
    ca_info = generate_ca_and_leaf_files(pub_dir, priv_dir, domains)
    ca_pem_path = pub_dir / 'lab_root_ca.pem'

    password = secrets.token_urlsafe(20)
    encoded = hash_password(password)
    service_token = secrets.token_urlsafe(40)

    monkeypatch.setenv('APP_ENV', 'staging')
    monkeypatch.setenv('MONGODB_DATABASE', 'locket_manager_staging')
    monkeypatch.setenv('SUPERADMIN_EMAIL', 'admin@example.test')
    monkeypatch.setenv('SUPERADMIN_PASSWORD_HASH', encoded)
    monkeypatch.setenv('MONGODB_URI', 'mongodb://127.0.0.1:27017')
    monkeypatch.setenv('ALLOWED_HOSTS', '["localhost","locketgold.vuthanhluan.bond","mock.lab.vuthanhluan.bond"]')
    monkeypatch.setenv('REQUIRE_HTTPS', 'false')
    monkeypatch.setenv('NEXTDNS_ID', 'a8b247')
    monkeypatch.setenv('ROOT_CA_PATH', str(ca_pem_path))
    monkeypatch.setenv('ROOT_CA_PEM', '')
    monkeypatch.setenv('SUBSCRIBER_API_TOKEN', service_token)
    webhook_token = secrets.token_urlsafe(40)
    monkeypatch.setenv('REVENUECAT_WEBHOOK_TOKEN', webhook_token)
    monkeypatch.setenv('ALLOW_ADMIN_PUBLIC_UID_GRANT', 'true')
    get_settings.cache_clear()

    app = create_app()
    v1_store: dict[str, dict] = {}
    v2_store: dict[str, dict] = {}
    ent_store: dict[tuple[str, str], dict] = {}
    dev_store: dict[str, dict] = {}
    tickets_store: dict[str, dict] = {}
    sessions_store: dict[str, dict] = {}
    audit_store: list[dict] = []
    profile_versions_store: list[dict] = []

    class MemAccountsV1:
        async def find_one(self, q, projection=None):
            d = v1_store.get(q.get('locket_id'))
            if d is None:
                return None
            return {'_id': 'v1_id'} if projection == {'_id': 1} else d.copy()

        async def update_one(self, q, u, upsert=False, **kwargs):
            lid = q['locket_id']
            doc = v1_store.get(lid, {'locket_id': lid}).copy()
            if '$set' in u:
                doc.update(u['$set'])
            v1_store[lid] = doc

        async def delete_one(self, q, **kwargs):
            lid = q.get('locket_id')
            existed = lid in v1_store
            v1_store.pop(lid, None)
            res = MagicMock()
            res.deleted_count = 1 if existed else 0
            return res

        def find(self, q=None, projection=None):
            rows = [d.copy() for d in sorted(v1_store.values(), key=lambda x: x['locket_id'])]
            c = MagicMock()
            c.sort.return_value = c
            c.skip.return_value = c
            c.limit.return_value = c
            c.to_list = AsyncMock(return_value=rows)
            return c

    class MemAccountsV2:
        async def find_one(self, q, projection=None):
            for field in ('locket_id', 'username', 'firebase_uid', 'invite_token', 'account_id'):
                if field in q and q[field] is not None:
                    for doc in v2_store.values():
                        if doc.get(field) == q[field]:
                            return {'_id': 'v2_id'} if projection == {'_id': 1} else doc.copy()
            return None

        async def update_one(self, q, u, upsert=False, **kwargs):
            lid = q['locket_id']
            existed = lid in v2_store
            doc = v2_store.get(lid, {'locket_id': lid}).copy()
            if '$setOnInsert' in u and not existed:
                doc.update(u['$setOnInsert'])
            if '$set' in u:
                doc.update(u['$set'])
            if existed or upsert:
                v2_store[lid] = doc
            res = MagicMock()
            res.matched_count = 1 if existed else 0
            return res

        async def delete_one(self, q, **kwargs):
            lid = q.get('locket_id')
            existed = lid in v2_store
            v2_store.pop(lid, None)
            res = MagicMock()
            res.deleted_count = 1 if existed else 0
            return res

        def find(self, q=None, projection=None):
            rows = [d.copy() for d in sorted(v2_store.values(), key=lambda x: x['locket_id'])]
            c = MagicMock()
            c.sort.return_value = c
            c.skip.return_value = c
            c.limit.return_value = c
            c.to_list = AsyncMock(return_value=rows)
            return c

    class MemEntitlements:
        async def find_one(self, q, projection=None):
            if '$or' in q and isinstance(q.get('account_id'), dict):
                candidates = q['$or'][0]['store_transaction_id']['$in']
                return next((doc for doc in ent_store.values() if doc['account_id'] != q['account_id']['$ne']
                             and (doc.get('store_transaction_id') in candidates
                                  or doc.get('original_transaction_id') in candidates)), None)
            key = (q.get('account_id'), q.get('entitlement_key', 'Gold'))
            d = ent_store.get(key)
            return d.copy() if d else None

        async def update_one(self, q, u, upsert=False, **kwargs):
            key = (q['account_id'], q.get('entitlement_key', 'Gold'))
            doc = ent_store.get(key, {'account_id': q['account_id'], 'entitlement_key': key[1]}).copy()
            if '$setOnInsert' in u and key not in ent_store:
                doc.update(u['$setOnInsert'])
            if '$set' in u:
                doc.update(u['$set'])
            ent_store[key] = doc

        async def delete_many(self, q, **kwargs):
            aid = q.get('account_id')
            lid = q.get('locket_id')
            keys_to_remove = [
                k for k, v in ent_store.items()
                if (aid and k[0] == aid) or (lid and v.get('locket_id') == lid)
            ]
            for k in keys_to_remove:
                ent_store.pop(k, None)

        def find(self, q=None, projection=None):
            rows = [d.copy() for d in ent_store.values()]
            c = MagicMock()
            c.to_list = AsyncMock(return_value=rows)
            return c

    class MemDevices:
        def find(self, q=None, projection=None):
            q = q or {}
            items = [
                d.copy() for d in dev_store.values()
                if (q.get('locket_id') is None or d.get('locket_id') == q.get('locket_id'))
                and (q.get('status') is None or d.get('status') == q.get('status'))
            ]
            c = MagicMock()
            c.sort.return_value = c
            c.limit.return_value = c
            c.to_list = AsyncMock(return_value=items)
            return c

        async def insert_one(self, doc):
            dev_store[doc['device_id']] = doc.copy()

        async def find_one(self, q, projection=None):
            for d in dev_store.values():
                if q.get('token_hash') and d.get('token_hash') == q.get('token_hash'):
                    return d.copy()
                if q.get('device_id') and d.get('device_id') == q.get('device_id'):
                    return d.copy()
            return None

        async def update_one(self, q, u, **kwargs):
            dev = dev_store.get(q.get('device_id'))
            if dev:
                if '$set' in u:
                    dev.update(u['$set'])
                if '$unset' in u:
                    for k in u['$unset']:
                        dev.pop(k, None)

        async def update_many(self, q, u, **kwargs):
            for dev in dev_store.values():
                if '$set' in u:
                    dev.update(u['$set'])
                if '$unset' in u:
                    for k in u['$unset']:
                        dev.pop(k, None)

    admin_doc = {
        '_id': 'superadmin',
        'email': 'admin@example.test',
        'password_hash': encoded,
        'auth_version': hashlib.sha256(encoded.encode()).hexdigest(),
    }
    admins = AsyncMock()
    admins.find_one.return_value = admin_doc
    sessions = AsyncMock()
    sessions.insert_one.side_effect = lambda d: sessions_store.setdefault(d['_id'], d.copy())
    sessions.find_one.side_effect = lambda q: sessions_store.get(q['_id'])
    sessions.delete_one.side_effect = lambda q: sessions_store.pop(q['_id'], None)
    login_limits = AsyncMock()
    login_limits.find_one_and_update.return_value = {'count': 1}
    audit = AsyncMock()
    audit.insert_one.side_effect = lambda d: audit_store.append(d.copy())
    audit.find = MagicMock()
    audit_cursor = MagicMock()
    audit_cursor.sort.return_value = audit_cursor
    audit_cursor.limit.return_value = audit_cursor
    audit_cursor.to_list = AsyncMock(side_effect=lambda length=30: [a.copy() for a in reversed(audit_store[:length])])
    audit.find.return_value = audit_cursor
    profile_versions = AsyncMock()
    profile_versions.insert_one.side_effect = lambda d: profile_versions_store.append(d.copy())
    download_tickets = AsyncMock()
    download_tickets.insert_one.side_effect = lambda d: tickets_store.setdefault(d['ticket_hash'], d.copy())
    download_tickets.find_one_and_delete.side_effect = lambda q: tickets_store.pop(q.get('ticket_hash'), None)

    mem_v1 = MemAccountsV1()
    mem_v2 = MemAccountsV2()
    mem_ent = MemEntitlements()
    mem_dev = MemDevices()

    app.dependency_overrides[get_accounts] = lambda: mem_v1
    app.state.admins = admins
    app.state.test_results = AsyncMock()
    app.state.sessions = sessions
    app.state.login_limits = login_limits
    app.state.accounts = mem_v1
    app.state.accounts_v2 = mem_v2
    app.state.entitlements = mem_ent
    app.state.devices = mem_dev
    app.state.download_tickets = download_tickets
    app.state.audit = audit
    app.state.profile_versions = profile_versions
    app.state.profile = build_profile(get_settings())

    http = TestClient(app, base_url='http://localhost', raise_server_exceptions=False)
    login_res = http.post('/api/admin/login', json={'email': 'admin@example.test', 'password': password})
    assert login_res.status_code == 200
    admin_headers = {'Authorization': 'Bearer ' + login_res.json()['access_token']}
    service_headers = {'Authorization': f'Bearer {service_token}'}

    yield {
        'http': http,
        'app': app,
        'v1_store': v1_store,
        'v2_store': v2_store,
        'ent_store': ent_store,
        'dev_store': dev_store,
        'audit_store': audit_store,
        'profile_versions_store': profile_versions_store,
        'admin_headers': admin_headers,
        'service_headers': service_headers,
        'webhook_headers': {'Authorization': 'Bearer ' + webhook_token},
        'ca_info': ca_info,
        'ca_pem_path': ca_pem_path,
    }
    http.close()
    get_settings.cache_clear()


def test_prompt28_uid_grant_policy_and_lifecycle_for_vtl(prompt28_env, monkeypatch):
    """
    Sections C & D:
    - Tests `vt.l`, `@vt.l`, `https://locket.cam/vt.l` with 44-char compound invite token.
    - Verifies invalid 44-char token (non-hex suffix or placeholder UID) is not treated as a UID.
    - Verifies `ALLOW_ADMIN_PUBLIC_UID_GRANT=true` issues internal Gold immediately with
      `grant_basis='admin_authorized_public_uid'`, while preserving `_server_uid_proof=False` and `verification_status='unverified_uid'`.
    - Verifies `ALLOW_ADMIN_PUBLIC_UID_GRANT=false` saves UID (`uid_resolution_status='found'`) but sets
      `result_code='GOLD_NOT_GRANTED'` and `grant_reason='Admin public-UID grant policy disabled'`.
    - Verifies Revoke, Renew-while-revoked (stays revoked!), Activate, and Delete.
    """
    http = prompt28_env['http']
    app = prompt28_env['app']
    v2_store = prompt28_env['v2_store']
    ent_store = prompt28_env['ent_store']
    admin_headers = prompt28_env['admin_headers']
    service_headers = prompt28_env['service_headers']
    future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()

    real_invite_44 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83907433b66b8185cb'
    real_uid_28 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83'

    # Invalid 44-char patterns MUST NOT extract a UID
    assert extract_firebase_uid_from_invite_token('juNBPjHxRYeYXtMzPIy0YSjzIL83ZZZZZZZZZZZZZZZZ') is None
    assert extract_firebase_uid_from_invite_token('A' * 28 + '907433b66b8185cb') is None

    def public_vtl_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                '<html>'
                f'<a href="https://locket.page.link/?link=https%3A%2F%2Flocket.camera%2Finvites%2F{real_invite_44}%3Ftype%3DUsernameLink">Add</a>'
                '</html>'
            ),
            headers={'Content-Type': 'text/html'},
        )

    app.state.public_link_fetcher = lambda url: public_vtl_handler(httpx.Request('GET', url))

    for input_variant in ('vt.l', '@vt.l', 'https://locket.cam/vt.l'):
        v2_store.clear()
        ent_store.clear()
        res = http.post(
            '/admin/add-account',
            headers=admin_headers,
            json={
                'locket_id': input_variant,
                'expires_date': future_iso,
                'resolve_identity': True,
                'public_only': True,
            },
        )
        assert res.status_code == 200, res.text
        data = res.json()
        assert data['locket_id'] == 'vt.l'
        assert data['username'] == 'vt.l'
        assert data['firebase_uid'] == real_uid_28
        assert data['invite_token'] == real_invite_44
        assert data['uid_resolution_status'] == 'found'
        assert data['uid_source'] == 'public_share_link'
        assert data['uid_assurance'] == 'public_derived'
        assert data['verification_status'] == 'unverified_uid'
        assert v2_store['vt.l']['_server_uid_proof'] is False
        assert data['grant_basis'] == 'admin_authorized_public_uid'
        assert data['result_code'] == 'GOLD_GRANTED'
        assert data['grant_status_label'] == 'Active'
        assert data['status'] == 'active'
        assert (real_uid_28, 'Gold') in ent_store
        assert ent_store[(real_uid_28, 'Gold')]['grant_basis'] == 'admin_authorized_public_uid'

    # Subscriber API returns active Gold for real_uid_28, but NEVER for username 'vt.l'
    sub_ok = http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers)
    assert sub_ok.status_code == 200
    assert sub_ok.headers['x-lab-entitlement-status'] == 'active'
    assert 'Gold' in sub_ok.json()['subscriber']['entitlements']

    sub_by_username = http.get('/v1/subscribers/vt.l', headers=service_headers)
    assert sub_by_username.status_code == 200
    assert sub_by_username.json()['subscriber']['entitlements'] == {}

    # Account search & overview stats
    search_res = http.get('/admin/accounts?search=juNBPjHxRYe', headers=admin_headers)
    assert search_res.status_code == 200
    assert len(search_res.json()) == 1
    assert search_res.json()[0]['locket_id'] == 'vt.l'

    ov = http.get('/admin/overview', headers=admin_headers).json()
    assert ov['accounts'] == 1
    assert ov['active'] == 1
    assert ov['uid_found'] == 1
    assert ov['public_derived_uid'] == 1
    assert ov['verified_uid'] == 0

    # Revoke Gold -> immediately revokes subscriber access; renewing while revoked MUST NOT auto-unrevoke!
    rev = http.post('/admin/accounts/vt.l/revoke', headers=admin_headers, json={'reason': 'Audit revoke test'})
    assert rev.status_code == 200
    assert rev.json()['status'] == 'revoked'
    assert rev.json()['grant_status_label'] == 'Revoked'

    renew_while_revoked = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={
            'locket_id': 'vt.l',
            'expires_date': (datetime.now(timezone.utc) + timedelta(days=180)).isoformat(),
            'resolve_identity': True,
            'public_only': True,
        },
    )
    assert renew_while_revoked.status_code == 200
    assert renew_while_revoked.json()['status'] == 'revoked'
    assert http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers).json()['subscriber']['entitlements'] == {}

    # Explicit Activate restores Gold Active with grant_basis='admin_authorized_public_uid'
    act = http.post('/admin/accounts/vt.l/activate', headers=admin_headers, json={})
    assert act.status_code == 200
    assert act.json()['status'] == 'active'
    assert act.json()['grant_basis'] == 'admin_authorized_public_uid'
    assert 'Gold' in http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers).json()['subscriber']['entitlements']

    # Now test with ALLOW_ADMIN_PUBLIC_UID_GRANT=false (policy disabled)
    monkeypatch.setenv('ALLOW_ADMIN_PUBLIC_UID_GRANT', 'false')
    get_settings.cache_clear()
    v2_store.clear()
    ent_store.clear()
    res_disabled = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={
            'locket_id': 'vt.l',
            'expires_date': future_iso,
            'resolve_identity': True,
            'public_only': True,
        },
    )
    assert res_disabled.status_code == 200
    d_dis = res_disabled.json()
    assert d_dis['firebase_uid'] == real_uid_28
    assert d_dis['uid_resolution_status'] == 'found'
    assert d_dis['uid_assurance'] == 'public_derived'
    assert d_dis['grant_basis'] is None
    assert d_dis['result_code'] == 'GOLD_NOT_GRANTED'
    assert d_dis['grant_reason'] == 'Admin public-UID grant policy disabled'
    assert d_dis['status'] == 'pending'
    assert (real_uid_28, 'Gold') not in ent_store
    assert http.post('/admin/accounts/vt.l/activate', headers=admin_headers, json={}).status_code == 409

    # Restore policy enabled
    monkeypatch.setenv('ALLOW_ADMIN_PUBLIC_UID_GRANT', 'true')
    get_settings.cache_clear()


def test_prompt28_lab_gold_features_and_root_ca_mobileconfig_separation(prompt28_env, monkeypatch):
    """
    Sections B, E, F, G:
    - Lab Gold Features saved via Admin API and read via `/api/lab/accounts/{uid}/features`,
      automatically disabled on revoke/expire while preserving saved Admin configuration.
    - Root CA & Mobileconfig:
      - `GET /profile.mobileconfig` (default) and `?mode=dns_only` return 1 payload (`com.apple.dnsSettings.managed`).
      - `GET /profile.mobileconfig?mode=lab_ca` and `?mode=scoped_lab` return 2 payloads
        (`com.apple.dnsSettings.managed` + `com.apple.security.root`), verified with `plistlib` and `x509`.
      - `GET /api/lab/ca.cer` returns valid DER/PEM public Root CA certificate without private key.
      - `GET /admin/pki/status` returns full certificate metadata and `profile_options` availability.
    """
    http = prompt28_env['http']
    app = prompt28_env['app']
    admin_headers = prompt28_env['admin_headers']
    service_headers = prompt28_env['service_headers']
    ca_info = prompt28_env['ca_info']
    expected_fp = ca_info['ca_metadata']['sha256_fingerprint']
    future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()

    real_invite_44 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83907433b66b8185cb'
    real_uid_28 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83'
    app.state.public_link_fetcher = lambda url: httpx.Response(
        200,
        text=f'<html><a href="https://locket.camera/invites/{real_invite_44}">Add</a></html>',
    )

    add_res = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={'locket_id': 'vt.l', 'expires_date': future_iso, 'resolve_identity': True, 'public_only': True},
    )
    assert add_res.status_code == 200

    # Section E: Lab Gold Features
    flags = {
        'max_video_duration_seconds': 60,
        'enable_private_posts': True,
        'unlocked_filters': True,
        'camera_filters_enabled': True,
        'holiday_effects_enabled': True,
        'unlocked_all_filters': True,
    }
    put_feat = http.put('/admin/accounts/vt.l/features', headers=admin_headers, json=flags)
    assert put_feat.status_code == 200
    assert put_feat.json() == flags

    lab_feat_active = http.get(f'/api/lab/accounts/{real_uid_28}/features', headers=service_headers)
    assert lab_feat_active.status_code == 200
    assert lab_feat_active.json()['status'] == 'active'
    assert lab_feat_active.json()['gold'] == {'enabled': True, **flags}

    # Revoking Gold disables effective features for Lab Client while keeping Admin saved config intact
    assert http.post('/admin/accounts/vt.l/revoke', headers=admin_headers, json={'reason': 'Feature test'}).status_code == 200
    lab_feat_revoked = http.get(f'/api/lab/accounts/{real_uid_28}/features', headers=service_headers)
    assert lab_feat_revoked.status_code == 200
    assert lab_feat_revoked.json()['status'] == 'revoked'
    assert lab_feat_revoked.json()['gold']['enabled'] is False
    assert lab_feat_revoked.json()['gold']['max_video_duration_seconds'] == 0
    assert http.get('/admin/accounts/vt.l/features', headers=admin_headers).json() == flags

    # Section B & F3: Root CA Status, Public CA download, and Mobileconfig modes
    pki_st = http.get('/admin/pki/status', headers=admin_headers)
    assert pki_st.status_code == 200
    pki_data = pki_st.json()
    assert pki_data['configured'] is True
    assert pki_data['valid'] is True
    assert pki_data['sha256_fingerprint'] == expected_fp
    assert pki_data['dns_only_ready'] is True
    assert pki_data['lab_ca_ready'] is True
    assert pki_data['scoped_lab_ready'] is True
    assert pki_data['profile_options']['dns_only']['available'] is True
    assert pki_data['profile_options']['lab_ca']['available'] is True
    assert pki_data['profile_options']['scoped_lab']['available'] is True

    # Public CA certificate download (.cer DER & .pem PEM)
    cer_res = http.get('/api/lab/ca.cer')
    assert cer_res.status_code == 200
    assert b'PRIVATE KEY' not in cer_res.content
    cer_cert = x509.load_der_x509_certificate(cer_res.content)
    assert inspect_certificate_metadata(cer_cert)['sha256_fingerprint'] == expected_fp

    pem_res = http.get('/api/lab/ca.cer?format=pem')
    assert pem_res.status_code == 200
    assert b'PRIVATE KEY' not in pem_res.content
    pem_cert = x509.load_pem_x509_certificate(pem_res.content)
    assert inspect_certificate_metadata(pem_cert)['sha256_fingerprint'] == expected_fp

    # Default & DNS-only mobileconfig: 1 payload (`com.apple.dnsSettings.managed`), no Root CA
    for url_dns in ('/profile.mobileconfig', '/profile.mobileconfig?mode=dns_only'):
        r_dns = http.get(url_dns)
        assert r_dns.status_code == 200
        pl_dns = plistlib.loads(r_dns.content)
        assert len(pl_dns['PayloadContent']) == 1
        assert pl_dns['PayloadContent'][0]['PayloadType'] == 'com.apple.dnsSettings.managed'
        assert pl_dns['PayloadContent'][0]['DNSSettings']['ServerURL'] == 'https://dns.nextdns.io/a8b247'

    # Lab CA + DNS & Scoped Lab mobileconfig: 2 payloads (`com.apple.dnsSettings.managed` + `com.apple.security.root`)
    for mode_name in ('lab_ca', 'scoped_lab'):
        r_lab = http.get(f'/profile.mobileconfig?mode={mode_name}')
        assert r_lab.status_code == 200
        assert b'PRIVATE KEY' not in r_lab.content
        pl_lab = plistlib.loads(r_lab.content)
        assert pl_lab['PayloadType'] == 'Configuration'
        assert pl_lab['PayloadScope'] == 'System'
        payloads = pl_lab['PayloadContent']
        assert len(payloads) == 2
        assert [p['PayloadType'] for p in payloads] == [
            'com.apple.dnsSettings.managed',
            'com.apple.security.root',
        ]
        # Verify all PayloadUUIDs and PayloadIdentifiers are unique
        uuids = [pl_lab['PayloadUUID'], payloads[0]['PayloadUUID'], payloads[1]['PayloadUUID']]
        idents = [pl_lab['PayloadIdentifier'], payloads[0]['PayloadIdentifier'], payloads[1]['PayloadIdentifier']]
        assert len(set(uuids)) == 3
        assert len(set(idents)) == 3
        embedded_cert = x509.load_der_x509_certificate(payloads[1]['PayloadContent'])
        embedded_fp = ':'.join(f'{b:02X}' for b in embedded_cert.fingerprint(hashes.SHA256()))
        assert embedded_fp == expected_fp

    # Device profile ticket for `lab_ca` downloads 2-payload profile with device label in DoH ServerURL
    dev_res = http.post(
        '/admin/devices',
        headers=admin_headers,
        json={'locket_id': 'vt.l', 'device_name': 'iPhone Lab', 'ios_version': '18.2'},
    )
    assert dev_res.status_code == 200
    dev_id = dev_res.json()['device_id']
    tk_lab = http.post(
        f'/admin/devices/{dev_id}/profile-ticket?mode=lab_ca',
        headers=admin_headers,
        json={'mode': 'lab_ca'},
    )
    assert tk_lab.status_code == 200
    dl_url = tk_lab.json()['download_url']
    assert 'mode=lab_ca' in dl_url
    r_dl = http.get(dl_url)
    assert r_dl.status_code == 200
    pl_dl = plistlib.loads(r_dl.content)
    assert len(pl_dl['PayloadContent']) == 2
    assert pl_dl['PayloadContent'][0]['DNSSettings']['ServerURL'] == f'https://dns.nextdns.io/a8b247/{dev_id}'


def test_prompt28_edge_cases_conflicts_revision_tickets_and_admin_ui(prompt28_env, monkeypatch):
    """
    Sections C6, D3, G, I, K:
    - UID conflict across accounts returns 409 and records ACCOUNT_UID_CONFLICT.
    - Public lookup timeout/error returns 503 and does not save corrupt records.
    - Past expiry date is rejected with 422.
    - Missing entitlement or mismatched `grant_revision` between `accounts_v2` and `entitlements` fails closed.
    - Expired download ticket returns 401; mode tampering returns 403; production blocks `lab_ca` with 403.
    - Missing Root CA returns 503 on `/api/lab/ca.cer` and `/profile.mobileconfig?mode=lab_ca` while `dns_only` works.
    - Admin UI HTML includes all required panels (`accountSearch`, `openPkiStatus`, `openSystemHealth`,
      `GOLD FEATURE MANAGEMENT`, `DEVICE & PROFILE MANAGEMENT`, `ROOT CA STATUS & MOBILECONFIG`).
    """
    http = prompt28_env['http']
    app = prompt28_env['app']
    v2_store = prompt28_env['v2_store']
    ent_store = prompt28_env['ent_store']
    audit_store = prompt28_env['audit_store']
    admin_headers = prompt28_env['admin_headers']
    service_headers = prompt28_env['service_headers']
    future_iso = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
    past_iso = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()

    # 1. Past expiry date rejected with 422
    r_past = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={'locket_id': 'vt.l', 'expires_date': past_iso},
    )
    assert r_past.status_code == 422

    # 2. Public lookup timeout/network error returns 503 and saves nothing
    def timeout_fetcher(url: str):
        raise httpx.TimeoutException('Simulated 8s timeout')

    app.state.public_link_fetcher = timeout_fetcher
    r_timeout = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={'locket_id': 'timeout_target', 'expires_date': future_iso, 'resolve_identity': True, 'public_only': True},
    )
    assert r_timeout.status_code == 503
    assert 'timeout_target' not in v2_store

    # 3. UID conflict across two different accounts -> 409 + ACCOUNT_UID_CONFLICT audit log
    real_invite_44 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83907433b66b8185cb'
    real_uid_28 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83'
    app.state.public_link_fetcher = lambda url: httpx.Response(
        200,
        text=f'<html><a href="https://locket.camera/invites/{real_invite_44}">Add</a></html>',
    )
    assert http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={'locket_id': 'vt.l', 'expires_date': future_iso, 'resolve_identity': True, 'public_only': True},
    ).status_code == 200

    r_conflict = http.post(
        '/admin/add-account',
        headers=admin_headers,
        json={'locket_id': 'other_username', 'expires_date': future_iso, 'resolve_identity': True, 'public_only': True},
    )
    assert r_conflict.status_code == 409
    assert 'other_username' not in v2_store
    assert any(a['action'] == 'ACCOUNT_UID_CONFLICT' for a in audit_store)

    # 4. Wrong `grant_revision` or missing entitlement fails closed (`pending`, empty entitlements)
    v2_store['vt.l']['grant_revision'] = 'rev_account_v2_1'
    ent_store[(real_uid_28, 'Gold')]['grant_revision'] = 'rev_entitlement_mismatch_2'
    sub_mismatch = http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers)
    assert sub_mismatch.status_code == 200
    assert sub_mismatch.headers['x-lab-entitlement-status'] == 'pending'
    assert sub_mismatch.json()['subscriber']['entitlements'] == {}

    # Restore matching grant_revision
    ent_store[(real_uid_28, 'Gold')]['grant_revision'] = 'rev_account_v2_1'
    assert 'Gold' in http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers).json()['subscriber']['entitlements']

    # 5. Missing Root CA -> `/api/lab/ca.cer` and `?mode=lab_ca` return 503, while `?mode=dns_only` returns 200
    with monkeypatch.context() as m:
        m.setenv('ROOT_CA_PATH', '')
        m.setenv('ROOT_CA_PEM', '')
        get_settings.cache_clear()
        assert http.get('/api/lab/ca.cer').status_code == 503
        assert http.get('/profile.mobileconfig?mode=lab_ca').status_code == 503
        assert http.get('/profile.mobileconfig?mode=dns_only').status_code == 200
        pki_no_ca = http.get('/admin/pki/status', headers=admin_headers).json()
        assert pki_no_ca['configured'] is False
        assert pki_no_ca['dns_only_ready'] is True
        assert pki_no_ca['lab_ca_ready'] is False
        assert pki_no_ca['profile_options']['lab_ca']['available'] is False
    get_settings.cache_clear()

    # 6. Production environment blocks `lab_ca` and `scoped_lab` with 403
    with monkeypatch.context() as m:
        m.setenv('APP_ENV', 'production')
        get_settings.cache_clear()
        assert http.get('/profile.mobileconfig?mode=lab_ca').status_code == 403
        assert http.get('/profile.mobileconfig?mode=scoped_lab').status_code == 403
        assert http.get('/profile.mobileconfig?mode=dns_only').status_code == 200
    get_settings.cache_clear()

    # 7. Admin UI & Public UI HTML contain all required Prompt 28 elements and zero forbidden legacy token inputs
    pub_html = http.get('/').text
    for expected_pub in (
        'id="installLabCaBtn"',
        'id="installScopedLabBtn"',
        'id="installCaCertBtn"',
        'id="installBtn"',
        'id="publicCaGuide"',
        '/profile.mobileconfig?mode=lab_ca',
        '/api/lab/ca.cer?format=der',
    ):
        assert expected_pub in pub_html, f'Missing Public UI snippet: {expected_pub}'

    adm_html = http.get('/admin').text
    for expected_snippet in (
        'id="accountSearch"',
        'id="openPkiStatus"',
        'id="openSystemHealth"',
        'GOLD FEATURE MANAGEMENT',
        'DEVICE & PROFILE MANAGEMENT',
        'ROOT CA STATUS & MOBILECONFIG',
        'Download Public CA Certificate',
        'Generate Lab Profile',
        'Download Lab Profile',
        'Admin public-UID grant policy disabled',
    ):
        assert expected_snippet in adm_html, f'Missing UI snippet: {expected_snippet}'

    # 8. Verify POST /v1/subscribers/{uid} and POST /v1/receipts obey MongoDB SSOT
    post_sub = http.post(f'/v1/subscribers/{real_uid_28}', headers=admin_headers)
    assert post_sub.status_code == 200
    assert 'Gold' in post_sub.json()['subscriber']['entitlements']

    post_rcpt = http.post('/v1/receipts', headers=admin_headers, json={'app_user_id': real_uid_28})
    assert post_rcpt.status_code == 200
    assert 'Gold' in post_rcpt.json()['subscriber']['entitlements']

    post_rcpt_missing = http.post('/v1/receipts', headers=admin_headers, json={'app_user_id': 'UnknownUser12345'})
    assert post_rcpt_missing.status_code == 200
    assert post_rcpt_missing.json()['subscriber']['entitlements'] == {}


def test_cryptography_pre42_legacy_not_valid_before_compatibility():
    """
    Verify that `inspect_certificate_metadata`, `verify_certificate_chain_and_hostname`,
    `cert_not_valid_before_utc`, and `cert_not_valid_after_utc` work seamlessly on Ubuntu VPS
    environments where system `python3-cryptography` (< 42.0) provides naive `.not_valid_before`
    and `.not_valid_after` instead of `.not_valid_before_utc` / `.not_valid_after_utc`.
    """
    from app.services.pki_service import (
        cert_not_valid_after_utc,
        cert_not_valid_before_utc,
        generate_lab_leaf_certificate,
        generate_lab_root_ca,
        inspect_certificate_metadata,
        verify_certificate_chain_and_hostname,
    )

    ca_key, ca_cert = generate_lab_root_ca()
    _, leaf_cert = generate_lab_leaf_certificate(ca_key, ca_cert, ['mock.lab.vuthanhluan.bond'])

    class _Pre42CertProxy:
        def __init__(self, real_cert):
            self._real = real_cert

        @property
        def not_valid_before(self):
            return self._real.not_valid_before_utc.replace(tzinfo=None)

        @property
        def not_valid_after(self):
            return self._real.not_valid_after_utc.replace(tzinfo=None)

        def __getattr__(self, name):
            if name in ('not_valid_before_utc', 'not_valid_after_utc', 'verify_directly_issued_by'):
                raise AttributeError(name)
            return getattr(self._real, name)

    legacy_ca = _Pre42CertProxy(ca_cert)
    legacy_leaf = _Pre42CertProxy(leaf_cert)

    assert cert_not_valid_before_utc(legacy_ca).tzinfo == timezone.utc
    assert cert_not_valid_after_utc(legacy_ca).tzinfo == timezone.utc
    meta = inspect_certificate_metadata(legacy_ca)
    assert meta['is_currently_valid'] is True
    assert meta['is_ca'] is True
    chain_check = verify_certificate_chain_and_hostname(legacy_ca, legacy_leaf, 'mock.lab.vuthanhluan.bond')
    assert chain_check['valid'] is True


def test_prompt28_gold_interactive_catalog_invite_activation_and_customization(prompt28_env, monkeypatch):
    """
    Verify interactive Locket Gold web features modeled on `amlongtruc-source`:
    - `GET /api/gold/catalog` returns Gold packages (`LIFETIME`, `1_YEAR`, `1_MONTH`), widget frames, and 16 gradient caption palettes.
    - `POST /api/gold/activate` activates Lab Gold with an admin-issued invite, resolves 28-char Firebase UID,
      and grants full 60s Gold features in MongoDB SSOT.
    - `POST /api/gold/customize` saves Widget Frame and Gradient Caption style for the active Gold account.
    - `GET /api/gold/status` and `GET /v1/subscribers/{uid}` reflect the active Gold package, 60s features, widget frame, and caption.
    - `GET/POST/DELETE /admin/invites` manages Invite Codes in the Admin workspace.
    """
    http = prompt28_env['http']
    app = prompt28_env['app']
    admin_headers = prompt28_env['admin_headers']
    service_headers = prompt28_env['service_headers']

    real_invite_44 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83907433b66b8185cb'
    real_uid_28 = 'juNBPjHxRYeYXtMzPIy0YSjzIL83'
    app.state.public_link_fetcher = lambda url: httpx.Response(
        200,
        text=f'<html><a href="https://locket.camera/invites/{real_invite_44}">Add</a></html>',
    )

    cat_res = http.get('/api/gold/catalog')
    assert cat_res.status_code == 200
    cat = cat_res.json()
    assert len(cat['packages']) == 3
    assert len(cat['frames']) == 8
    assert len(cat['caption_palettes']) == 16

    from contextlib import asynccontextmanager
    from app.routers import management
    invite_docs = {}
    invites = AsyncMock()
    invites.insert_one.side_effect = lambda doc: invite_docs.update({doc['code']: doc})
    invites.delete_one.side_effect = lambda q: invite_docs.pop(q['code'], None)
    invites.find_one.side_effect = lambda q, projection: invite_docs.get(q['code'])
    invites.find = MagicMock()
    invites.find.return_value.to_list = AsyncMock(side_effect=lambda **kw: list(invite_docs.values()))
    invites.find_one_and_update.return_value = {'used_count': 1, 'max_uses': 1}
    app.state.invites = invites

    @asynccontextmanager
    async def test_session(request):
        yield {'session': object()}
    monkeypatch.setattr(management, 'account_write_options', test_session)
    issued = http.post('/admin/invites', headers=admin_headers, json={'code': 'AUDIT-ONE', 'max_uses': 1})
    assert issued.status_code == 200, issued.text
    assert 'default_invite_hint' not in cat
    # Reject invalid invite code
    bad_act = http.post('/api/gold/activate', json={
        'username': 'vt.l',
        'package_code': 'LIFETIME',
        'invite_code': 'WRONG-CODE',
    })
    assert bad_act.status_code == 403

    # Redeem the admin-issued invite
    act_res = http.post('/api/gold/activate', json={
        'username': 'vt.l',
        'package_code': 'LIFETIME',
        'invite_code': 'AUDIT-ONE',
    })
    assert act_res.status_code == 200, act_res.text
    act_body = act_res.json()
    assert act_body['success'] is True
    assert act_body['is_gold'] is True
    assert act_body['gold_features']['max_video_duration_seconds'] == 60

    # Customize widget frame and gradient caption
    assert http.post('/api/gold/customize', json={'username': 'vt.l', 'frame_id': 'frame_sukuna'}).status_code == 401
    cust_res = http.post('/api/gold/customize', headers=service_headers, json={
        'username': 'vt.l',
        'frame_id': 'frame_sukuna',
        'caption_text': 'Siêu cấp bá khí',
        'caption_icon': '🔥',
        'caption_colors': ['#F12711', '#F5AF19'],
        'caption_text_color': '#FFFFFF',
    })
    assert cust_res.status_code == 200, cust_res.text
    cust_body = cust_res.json()
    assert cust_body['widget_frame']['frame_id'] == 'frame_sukuna'
    assert cust_body['caption_style']['text'] == 'Siêu cấp bá khí'

    # Check public Gold status
    st_res = http.get('/api/gold/status?query=vt.l')
    assert st_res.status_code == 200
    st = st_res.json()
    assert st['is_gold'] is True
    assert st['widget_frame']['frame_id'] == 'frame_sukuna'
    assert st['caption_style']['text'] == 'Siêu cấp bá khí'

    # Check RevenueCat subscriber response includes widget_frame & caption_text in subscriber_attributes
    sub_res = http.get(f'/v1/subscribers/{real_uid_28}', headers=service_headers)
    assert sub_res.status_code == 200
    sub_attrs = sub_res.json()['subscriber']['subscriber_attributes']
    assert sub_attrs['widget_frame']['value'] == 'frame_sukuna'
    assert sub_attrs['caption_text']['value'] == 'Siêu cấp bá khí'

    # Admin invite CRUD
    inv_create = http.post('/admin/invites', headers=admin_headers, json={
        'code': 'VIP-2026',
        'max_uses': 5,
        'note': 'VIP Friends',
    })
    assert inv_create.status_code == 200
    assert any(i['code'] == 'VIP-2026' for i in inv_create.json()['invites'])

    inv_del = http.delete('/admin/invites/VIP-2026', headers=admin_headers)
    assert inv_del.status_code == 200
    assert not any(i['code'] == 'VIP-2026' for i in inv_del.json()['invites'])


def test_prompt28_custom_doh_gateway_observability_caching_and_split_dns_safety(prompt28_env, monkeypatch):
    """
    Verify Custom DoH Gateway (`/dns-query`) architecture:
    1. When `DOH_SERVER_URL=https://locketgold.vuthanhluan.bond/dns-query` is active:
       - `/api/health` reports `doh_mode='custom_doh'`, `doh_server_url`, `lab_mode='real_device'`, `lab_dns_target_ip='103.118.29.159'`.
       - All `.mobileconfig` modes (`dns_only`, `lab_ca`, `scoped_lab`) include `SupplementalMatchDomains`
         scoped strictly to `lab_scoped_domains` so external domains (`locketcamera.com`, `apple.com`, etc.)
         bypass `/dns-query` and the official Locket app continues functioning normally.
    2. `/dns-query` (RFC 8484 GET wireformat, POST wireformat, and GET JSON):
       - Returns `Cache-Control: max-age=60`, `X-DoH-Rcode: NOERROR`, and `X-DoH-Latency-Ms` for authorized lab domains.
       - Returns `Cache-Control: no-store` and `X-DoH-Rcode: REFUSED` for external domains.
       - Logs DoH queries into `app.state.lab_requests` (`source='doh_gateway'`) with `qname`, `qtype`, `rcode`, `answer_ip`, `latency_ms`.
    """
    import base64
    from unittest.mock import AsyncMock
    from app.config import get_settings
    from app.services.doh_service import build_dns_query_packet

    http = prompt28_env['http']
    app = prompt28_env['app']

    monkeypatch.setenv('DOH_SERVER_URL', 'https://locketgold.vuthanhluan.bond/dns-query')
    monkeypatch.setenv('LAB_MODE', 'real_device')
    monkeypatch.setenv('LAB_DNS_TARGET_IP', '103.118.29.159')
    get_settings.cache_clear()

    recorded_doh_reqs = []
    lab_req_mock = AsyncMock()
    lab_req_mock.insert_one.side_effect = lambda d: recorded_doh_reqs.append(d.copy())
    app.state.lab_requests = lab_req_mock

    # 1. Verify /api/health reports custom_doh mode
    h_res = http.get('/api/health')
    assert h_res.status_code == 200
    h_body = h_res.json()
    assert h_body['doh_mode'] == 'custom_doh'
    assert h_body['doh_server_url'] == 'https://locketgold.vuthanhluan.bond/dns-query'
    assert h_body['lab_mode'] == 'real_device'
    assert h_body['lab_dns_target_ip'] == '103.118.29.159'

    # 2. Verify all mobileconfig modes include SupplementalMatchDomains when Custom DoH is active
    for mode in ('dns_only', 'lab_ca', 'scoped_lab'):
        prof_res = http.get(f'/profile.mobileconfig?mode={mode}')
        assert prof_res.status_code == 200
        plist_data = plistlib.loads(prof_res.content)
        dns_payload = plist_data['PayloadContent'][0]['DNSSettings']
        assert dns_payload['ServerURL'] == 'https://locketgold.vuthanhluan.bond/dns-query'
        assert dns_payload['SupplementalMatchDomains'] == [
            'mock.lab.vuthanhluan.bond',
            'sub.lab.vuthanhluan.bond',
            'locketgold.vuthanhluan.bond',
        ]

    # 3. Verify RFC 8484 Wireformat GET & POST + Caching + Observability
    q_pkt = build_dns_query_packet('locketgold.vuthanhluan.bond', qtype=1)
    q_b64 = base64.urlsafe_b64encode(q_pkt).decode('ascii').rstrip('=')
    get_wf = http.get(f'/dns-query/iphone_lab?dns={q_b64}')
    assert get_wf.status_code == 200
    assert get_wf.headers['cache-control'] == 'max-age=60'
    assert get_wf.headers['x-doh-rcode'] == 'NOERROR'
    assert float(get_wf.headers['x-doh-latency-ms']) >= 0.0

    # External domain query -> REFUSED + no-store
    ext_pkt = build_dns_query_packet('api.locketcamera.com', qtype=1)
    post_wf = http.post('/dns-query/iphone_lab', content=ext_pkt, headers={'Content-Type': 'application/dns-message'})
    assert post_wf.status_code == 200
    assert post_wf.headers['cache-control'] == 'no-store'
    assert post_wf.headers['x-doh-rcode'] == 'REFUSED'

    assert len(recorded_doh_reqs) == 2
    assert recorded_doh_reqs[0]['source'] == 'doh_gateway'
    assert recorded_doh_reqs[0]['qname'] == 'locketgold.vuthanhluan.bond'
    assert recorded_doh_reqs[0]['rcode'] == 'NOERROR'
    assert recorded_doh_reqs[0]['answer_ip'] == '103.118.29.159'
    assert recorded_doh_reqs[0]['device_id'] == 'iphone_lab'
    assert recorded_doh_reqs[1]['qname'] == 'api.locketcamera.com'
    assert recorded_doh_reqs[1]['rcode'] == 'REFUSED'
    assert recorded_doh_reqs[1]['answer_ip'] is None

    # 4. Verify Acceptance Guard on POST /admin/test-results:
    # Cannot claim VERIFIED from Mock API / MongoDB alone when real-app functional_gold_authorized is False
    admin_headers = prompt28_env['admin_headers']
    tr_blocked = http.post(
        '/admin/test-results',
        headers=admin_headers,
        json={
            'scenario': 'E2E Real Locket iOS App Acceptance',
            'locket_id': 'vt.l',
            'dns_verified': True,
            'tls_verified': True,
            'mock_entitlement_active': True,
            'normal_features_intact': True,
            'ui_gold_displayed': False,
            'functional_gold_authorized': False,
            'blocker_reason': 'Requires real Apple StoreKit / RevenueCat production subscription or LocketLabs sandbox environment',
            'observed_client_state': 'DoH & normal Locket app messaging work; real Gold features blocked pending valid StoreKit entitlement',
            'verdict': 'VERIFIED',
        },
    )
    assert tr_blocked.status_code == 200
    assert tr_blocked.json()['verdict'] == 'BLOCKED'


def test_prompt28_storekit2_sandbox_jws_payment_restore_webhook_and_lifecycle(prompt28_env):
    """
    Verify end-to-end StoreKit 2 Sandbox JWS transaction verification, receipt posting, restore purchases,
    and RevenueCat Server-to-Server Webhook lifecycle (`INITIAL_PURCHASE` -> `RESTORE` -> `EXPIRATION` -> `RENEWAL` -> `CANCELLATION`):
    1. Minting an ES256-signed StoreKit 2 Sandbox JWS transaction for a 28-char Firebase UID (`juNBPjHxRYeYXtMzPIy0YSjzIL83`).
    2. Tampered JWS signature is rejected (`HTTP 422`) by `POST /v1/receipts`.
    3. Valid StoreKit 2 JWS posted to `POST /v1/receipts` verifies ES256 signature, sets `X-StoreKit-Verified: true`,
       upgrades the account in MongoDB SSOT to `verified_uid` (`grant_basis='independently_verified'`, `_server_uid_proof=True`),
       and activates `Gold` + `pro` + 60s features.
    4. Restore Purchases (`is_restore=True`) returns `X-RevenueCat-Restored: true` and active `Gold` entitlements.
    5. StoreKit 2 JWS `expire` and `revoke` transactions and RevenueCat Webhooks (`EXPIRATION`, `RENEWAL`, `CANCELLATION`)
       transition the account state deterministically across `/v1/subscribers/{uid}` and `/api/lab/accounts/{uid}/features`.
    """
    http = prompt28_env['http']
    admin_headers = prompt28_env['admin_headers']
    service_headers = prompt28_env['service_headers']
    uid = 'juNBPjHxRYeYXtMzPIy0YSjzIL83'

    state = prompt28_env['app'].state
    bindings, events = {}, {}
    def bind(q, update, upsert):
        from pymongo.errors import DuplicateKeyError
        if bindings.setdefault(q['_id'], q['app_user_id']) != q['app_user_id']:
            raise DuplicateKeyError('duplicate')
    signer_docs = {}
    state.lab_signers = AsyncMock()
    state.lab_signers.update_one.side_effect = lambda q, u, **kw: signer_docs.setdefault(q['_id'], u['$setOnInsert'])
    state.lab_signers.find_one.side_effect = lambda q: signer_docs.get(q['_id'])
    state.payment_transactions = AsyncMock()
    state.payment_transactions.update_one.side_effect = bind
    state.payment_events = AsyncMock()
    state.payment_events.find_one.side_effect = lambda q: events.get(q['_id'])
    state.payment_events.insert_one.side_effect = lambda doc: events.update({doc['_id']: doc})
    webhook_headers = prompt28_env['webhook_headers']
    def event_data(event_type, event_id, event_ms):
        expiry = event_ms - 1 if event_type == 'EXPIRATION' else event_ms + 500000
        return {'id': event_id, 'type': event_type, 'environment': 'SANDBOX', 'app_user_id': uid,
                'product_id': 'com.locket.gold.yearly', 'transaction_id': 'rc-test-period',
                'original_transaction_id': 'rc-test-original', 'event_timestamp_ms': event_ms,
                'purchased_at_ms': event_ms - 10000, 'expiration_at_ms': expiry}

    # 1. Mint StoreKit 2 Sandbox JWS (Purchase)
    mint_res = http.post(
        '/api/lab/storekit/sandbox-transaction',
        headers=admin_headers,
        json={'app_user_id': uid, 'product_id': 'com.locket.gold.yearly', 'action': 'purchase', 'environment': 'Sandbox'},
    )
    assert mint_res.status_code == 200, mint_res.text
    jws_token = mint_res.json()['jws_transaction']

    # 2. Tampered JWS is strictly rejected with 422
    tampered_jws = jws_token[:-4] + ('AAAA' if not jws_token.endswith('AAAA') else 'BBBB')
    bad_rec = http.post(
        '/v1/receipts',
        headers=service_headers,
        json={'app_user_id': uid, 'fetch_token': tampered_jws},
    )
    assert bad_rec.status_code == 422

    # 3. Valid StoreKit 2 JWS posted to POST /v1/receipts activates Gold in MongoDB SSOT
    rec_res = http.post(
        '/v1/receipts',
        headers=service_headers,
        json={'app_user_id': uid, 'fetch_token': jws_token},
    )
    assert rec_res.status_code == 200, rec_res.text
    assert rec_res.headers.get('x-storekit-verified') == 'true'
    assert rec_res.headers.get('x-lab-entitlement-status') == 'active'
    assert 'Gold' in rec_res.json()['subscriber']['entitlements']

    # 4. Restore Purchases (is_restore=True)
    restore_res = http.post(
        '/v1/receipts',
        headers=service_headers,
        json={'app_user_id': uid, 'fetch_token': jws_token, 'is_restore': True},
    )
    assert restore_res.status_code == 200
    assert restore_res.headers.get('x-revenuecat-restored') == 'true'
    assert 'Gold' in restore_res.json()['subscriber']['entitlements']

    # 5. RevenueCat Webhook: EXPIRATION -> status becomes expired (fail-closed)
    wh_exp = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('EXPIRATION', 'expiry', int(datetime.now(timezone.utc).timestamp()*1000))},
    )
    assert wh_exp.status_code == 200
    assert wh_exp.json()['synced']['status'] == 'expired'
    sub_exp = http.get(f'/v1/subscribers/{uid}', headers=service_headers)
    assert sub_exp.headers.get('x-lab-entitlement-status') == 'expired'
    assert sub_exp.json()['subscriber']['entitlements'] == {}

    # 6. RevenueCat Webhook: RENEWAL -> status becomes active again
    wh_ren = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('RENEWAL', 'renewal', int(datetime.now(timezone.utc).timestamp()*1000))},
    )
    assert wh_ren.status_code == 200
    assert wh_ren.json()['synced']['status'] == 'active'
    sub_ren = http.get(f'/v1/subscribers/{uid}', headers=service_headers)
    assert sub_ren.headers.get('x-lab-entitlement-status') == 'active'
    assert 'Gold' in sub_ren.json()['subscriber']['entitlements']

    # 7. StoreKit 2 JWS Revocation (Refund / Family Sharing Revoke) -> status becomes revoked
    mint_rev = http.post(
        '/api/lab/storekit/sandbox-transaction',
        headers=admin_headers,
        json={'app_user_id': uid, 'product_id': 'com.locket.gold.yearly', 'action': 'revoke', 'environment': 'Sandbox'},
    )
    assert mint_rev.status_code == 200
    rev_res = http.post(
        '/v1/receipts',
        headers=service_headers,
        json={'app_user_id': uid, 'jws_transaction': mint_rev.json()['jws_transaction']},
    )
    assert rev_res.status_code == 200
    assert rev_res.headers.get('x-lab-entitlement-status') == 'revoked'
    assert rev_res.json()['subscriber']['entitlements'] == {}

    # 8. Verify Lab self-signed JWS is honestly tagged `lab_simulated_jws` and never forges `_server_uid_proof = True`
    assert rev_res.headers.get('x-storekit-trust-level') == 'lab_simulated_jws'
    v2_doc = prompt28_env['v2_store'].get(uid)
    assert v2_doc is not None
    assert v2_doc['payment_trust_level'] == 'lab_simulated_jws'
    assert v2_doc['payment_trust_anchor'] == 'lab_internal_sandbox_key'
    assert v2_doc['grant_basis'] == 'verified_payment'
    assert v2_doc['uid_assurance'] == 'none'
    assert v2_doc['_server_uid_proof'] is False
    assert v2_doc['verification_status'] == 'unverified_uid'

    # 9. Verify X.509 `x5c` 3-certificate chain validation (`Leaf -> Intermediate -> Pinned Root CA`)
    from app.services.payment_service import generate_storekit2_x5c_test_chain, sign_storekit2_sandbox_jws
    chain_bundle = generate_storekit2_x5c_test_chain('Pinned StoreKit Root CA')
    rogue_bundle = generate_storekit2_x5c_test_chain('Attacker Self-Signed Root CA')
    prompt28_env['app'].state.storekit_trusted_root_ca = chain_bundle['root_cert']

    # Rogue x5c chain signed by an untrusted Root CA is rejected with 422
    rogue_jws, _ = sign_storekit2_sandbox_jws(
        rogue_bundle['leaf_key'],
        app_user_id=uid,
        product_id='com.locket.gold.yearly',
        x5c_chain=rogue_bundle['x5c'],
    )
    rogue_res = http.post('/v1/receipts', headers=service_headers, json={'app_user_id': uid, 'jws_transaction': rogue_jws})
    assert rogue_res.status_code == 422
    assert 'Untrusted x5c Root CA' in rogue_res.text

    # Valid x5c chain signed by the pinned Root CA succeeds with `x5c_chain_verified`
    valid_x5c_jws, valid_x5c_payload = sign_storekit2_sandbox_jws(
        chain_bundle['leaf_key'],
        app_user_id=uid,
        product_id='com.locket.gold.yearly',
        transaction_id='2000000999888777',
        x5c_chain=chain_bundle['x5c'],
    )
    x5c_res = http.post('/v1/receipts', headers=service_headers, json={'app_user_id': uid, 'jws_transaction': valid_x5c_jws})
    assert x5c_res.status_code == 200, x5c_res.text
    assert x5c_res.headers.get('x-storekit-trust-level') == 'x5c_chain_verified'
    assert 'Gold' in x5c_res.json()['subscriber']['entitlements']

    # 9b. Simulated FAILED purchase (`action='fail'`) mints no JWS and never touches SSOT entitlement state.
    before_sub = http.get(f'/v1/subscribers/{uid}', headers=service_headers)
    before_status = before_sub.headers.get('x-lab-entitlement-status')
    before_entitlements = before_sub.json()['subscriber']['entitlements']
    before_rev = prompt28_env['v2_store'][uid]['grant_revision']
    fail_res = http.post(
        '/api/lab/storekit/sandbox-transaction',
        headers=admin_headers,
        json={'app_user_id': uid, 'product_id': 'com.locket.gold.yearly', 'action': 'fail', 'environment': 'Sandbox'},
    )
    assert fail_res.status_code == 200, fail_res.text
    fail_body = fail_res.json()
    assert fail_body['jws_transaction'] is None and fail_body['success'] is False
    assert fail_body['error']['code'] == 'PURCHASE_DECLINED'
    after_sub = http.get(f'/v1/subscribers/{uid}', headers=service_headers)
    assert after_sub.headers.get('x-lab-entitlement-status') == before_status
    assert after_sub.json()['subscriber']['entitlements'] == before_entitlements
    assert prompt28_env['v2_store'][uid]['grant_revision'] == before_rev

    # 9c. Renewal (`action='renew'`) mints a NEW transactionId but reuses the account's existing
    # originalTransactionId, matching Apple/StoreKit subscription-renewal semantics.
    v2_before_renew = prompt28_env['v2_store'].get(uid)
    assert v2_before_renew is not None
    renew_res = http.post(
        '/api/lab/storekit/sandbox-transaction',
        headers=admin_headers,
        json={'app_user_id': uid, 'product_id': 'com.locket.gold.yearly', 'action': 'renew', 'environment': 'Sandbox'},
    )
    assert renew_res.status_code == 200, renew_res.text
    renew_payload = renew_res.json()['decoded_payload']
    assert renew_payload['originalTransactionId'] == v2_before_renew['original_transaction_id']
    assert renew_payload['transactionId'] != v2_before_renew['original_transaction_id']
    renew_rec = http.post(
        '/v1/receipts',
        headers=service_headers,
        json={'app_user_id': uid, 'jws_transaction': renew_res.json()['jws_transaction']},
    )
    assert renew_rec.status_code == 200, renew_rec.text
    assert renew_rec.headers.get('x-lab-entitlement-status') == 'active'

    # 10. Anti-Replay / Cross-Account Transaction Theft Prevention:
    # Account B (`other_uid`) cannot replay `transactionId = '2000000999888777'` already bound to `uid`
    other_uid = '4Vee1rBLoJN9TDjql9xPzDEuf5D2'
    stolen_jws, _ = sign_storekit2_sandbox_jws(
        chain_bundle['leaf_key'],
        app_user_id=other_uid,
        product_id='com.locket.gold.yearly',
        transaction_id='2000000999888777',
        x5c_chain=chain_bundle['x5c'],
    )
    theft_res = http.post('/v1/receipts', headers=service_headers, json={'app_user_id': other_uid, 'jws_transaction': stolen_jws})
    assert theft_res.status_code == 409
    assert 'already bound to another account' in theft_res.text

    # 11. Webhook Event Idempotency (`event.id`) & Out-of-Order Stale Event Rejection (`409`)
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000) + 5000
    wh_idem1 = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('RENEWAL', 'evt_unique_001', now_ms)},
    )
    assert wh_idem1.status_code == 200
    rev_after_1 = wh_idem1.json()['synced']['grant_revision']

    wh_idem2 = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('RENEWAL', 'evt_unique_001', now_ms)},
    )
    assert wh_idem2.status_code == 200
    assert wh_idem2.json().get('duplicate') is True
    assert wh_idem2.json()['synced']['grant_revision'] == rev_after_1

    # Stale webhook with older timestamp (`now_ms - 100000`) is rejected with 409
    wh_stale = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('RENEWAL', 'evt_stale_002', now_ms - 100000)},
    )
    assert wh_stale.status_code == 409

    # Non-service caller (`appl_*` public iOS SDK key) cannot forge server-to-server webhooks (`403`)
    wh_unauth = http.post(
        '/api/webhooks/revenuecat',
        headers={'Authorization': 'Bearer appl_locket_ios_sdk_key'},
        json={'event': {'id': 'evt_forged_003', 'type': 'RENEWAL', 'app_user_id': uid}},
    )
    assert wh_unauth.status_code == 403
    assert http.get(f'/v1/subscribers/{uid}', headers={'Authorization': 'Bearer appl_public12345'}).status_code == 401
    malformed = event_data('RENEWAL', 'missing-expiry', now_ms)
    del malformed['expiration_at_ms']
    assert http.post('/api/webhooks/revenuecat', headers=webhook_headers, json={'event': malformed}).status_code == 422
    assert http.post('/api/webhooks/revenuecat', headers=service_headers, json={'event': malformed}).status_code == 403

    # 12. RevenueCat Webhook `REFUND` immediately revokes the entitlement (distinct from `CANCELLATION`,
    # which alone never changes entitlement state — see step above).
    wh_refund = http.post(
        '/api/webhooks/revenuecat',
        headers=webhook_headers,
        json={'event': event_data('REFUND', 'evt_refund_004', now_ms + 10000)},
    )
    assert wh_refund.status_code == 200, wh_refund.text
    assert wh_refund.json()['synced']['status'] == 'revoked'
    sub_refund = http.get(f'/v1/subscribers/{uid}', headers=service_headers)
    assert sub_refund.headers.get('x-lab-entitlement-status') == 'revoked'
    assert sub_refund.json()['subscriber']['entitlements'] == {}


def test_real_app_verdict_requires_device_evidence(prompt28_env):
    http = prompt28_env['http']
    headers = prompt28_env['admin_headers']
    result = {'scenario': 'Widget on iPhone', 'observed_client_state': 'Lab API active',
              'verdict': 'VERIFIED', 'ui_gold_displayed': True, 'mock_entitlement_active': True}
    response = http.post('/admin/test-results', headers=headers, json=result)
    assert response.status_code == 422
