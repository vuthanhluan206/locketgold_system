from datetime import date, datetime, time, timezone
from typing import Annotated, Literal
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

ACCOUNT_ID_REGEX = r'^[A-Za-z0-9_$:@.\-]{1,128}$'
AccountId = Annotated[str, Field(min_length=1, max_length=128, pattern=r'^[A-Za-z0-9_$:@.\-]+$')]
EntitlementStatus = Literal['active', 'expired', 'revoked', 'pending', 'unauthorized']
VerificationStatus = Literal['verified_uid', 'unverified_uid', 'unverified_handle', 'manual_lab_id']
VerificationMethod = Literal[
    'trusted_proof',
    'authenticated_lookup',
    'direct_uid',
    'format_only_uid',
    'link_handle_only',
    'admin_manual_override',
]
IdentityResolutionStatus = Literal[
    'resolved',
    'resolved_uid',
    'verified_uid',
    'uid_resolved',
    'invite_token_found',
    'not_found',
    'auth_required',
    'session_expired',
    'rate_limited',
    'lookup_unavailable',
    'invalid_link',
    'invalid_response',
    'uid_missing',
    'username_mismatch',
    'uid_conflict',
    'verification_required',
    'conflict',
    'unverified',
]
UidResolutionStatus = Literal['found', 'not_found', 'lookup_error', 'conflict', 'pending']
UidSource = Literal['payment_subject', 'public_share_link', 'verified_provider', 'verified_cache', 'admin_manual_input', 'none']
UidAssurance = Literal['public_derived', 'independently_verified', 'unverified_manual', 'none']
GrantBasis = Literal['independently_verified', 'admin_authorized_public_uid', 'none']
AccountResultCode = Literal[
    'UID_FOUND',
    'UID_NOT_FOUND',
    'UID_CONFLICT',
    'UID_LOOKUP_ERROR',
    'GOLD_GRANTED',
    'GOLD_NOT_GRANTED',
]


def _is_public_uid_grant_policy_enabled() -> bool:
    try:
        from .config import get_settings
        return bool(get_settings().allow_admin_public_uid_grant)
    except Exception:
        return False


def _is_production_env() -> bool:
    try:
        from .config import get_settings
        return get_settings().app_env == 'production'
    except Exception:
        return True


def normalize_expiry(value) -> datetime:
    if isinstance(value, str):
        value = date.fromisoformat(value) if len(value) == 10 else datetime.fromisoformat(value.replace('Z', '+00:00'))
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime.combine(value, time(23, 59, 59), tzinfo=timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('expires_date must be a date or a datetime with timezone')
    return value.astimezone(timezone.utc)


def has_verified_payment(record: dict) -> bool:
    allowed_trust_pairs = {
        ('x5c_pinned_root_ca', 'x5c_chain_verified'),
        ('revenuecat_webhook_token', 'webhook_authenticated'),
    }
    if not _is_production_env():
        allowed_trust_pairs.add(('lab_internal_sandbox_key', 'lab_simulated_jws'))
    return (
        record.get('grant_basis') == 'verified_payment'
        and bool(record.get('store_transaction_id'))
        and (record.get('payment_trust_anchor'), record.get('payment_trust_level')) in allowed_trust_pairs
    )


def compute_entitlement_status(account: dict | None, now: datetime | None = None) -> tuple[EntitlementStatus, datetime | None]:
    """Single Source of Truth for account entitlement status. Fails closed on missing or invalid records."""
    now = now if now is not None else datetime.now(timezone.utc)
    if not account or not isinstance(account, dict):
        return 'unauthorized', None

    explicit_status = str(account.get('status') or '').lower()
    if explicit_status == 'revoked' or account.get('revoked_at') is not None or account.get('is_active') is False:
        try:
            raw_exp = account.get('expires_date') or account.get('expires_at') or account.get('gold_expires_at')
            expiry = normalize_expiry(raw_exp) if raw_exp is not None else None
        except (ValueError, TypeError, KeyError):
            expiry = None
        return 'revoked', expiry

    if explicit_status == 'pending':
        try:
            raw_exp = account.get('expires_date') or account.get('expires_at') or account.get('gold_expires_at')
            expiry = normalize_expiry(raw_exp) if raw_exp is not None else None
        except (ValueError, TypeError, KeyError):
            expiry = None
        return 'pending', expiry

    try:
        raw_exp = account.get('expires_date') if 'expires_date' in account else (
            account.get('expires_at') or account.get('gold_expires_at')
        )
        expiry = normalize_expiry(raw_exp) if raw_exp is not None else None
    except (ValueError, TypeError, KeyError):
        expiry = None

    try:
        raw_grace = account.get('grace_period_expires_date')
        grace_expiry = normalize_expiry(raw_grace) if raw_grace is not None else None
    except (ValueError, TypeError, KeyError):
        grace_expiry = None

    if expiry is None:
        return 'expired', None

    eff_expiry = None
    if expiry > now:
        eff_expiry = expiry
    elif grace_expiry is not None and grace_expiry > now:
        eff_expiry = grace_expiry
    else:
        return 'expired', expiry

    if explicit_status == 'pending':
        return 'pending', eff_expiry

    if 'verification_status' in account or '_server_uid_proof' in account or 'grant_basis' in account:
        is_indep_verified = (
            account.get('verification_status') == 'verified_uid'
            and account.get('_server_uid_proof') is True
        )
        fb_val = account.get('firebase_uid')
        is_admin_public_grant = (
            _is_public_uid_grant_policy_enabled()
            and account.get('grant_basis') == 'admin_authorized_public_uid'
            and account.get('verification_source') == 'locket_public_share_link'
            and isinstance(fb_val, str)
            and len(fb_val.strip()) == 28
            and fb_val.strip().isalnum()
        )
        if not (is_indep_verified or is_admin_public_grant or has_verified_payment(account)):
            return 'pending', eff_expiry

    return 'active', eff_expiry


class AccountInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    locket_id: str = Field(min_length=1, max_length=256)
    expires_date: AwareDatetime
    username: str | None = Field(default=None, max_length=64, pattern=r'^[A-Za-z0-9_.\-]*$')
    firebase_uid: str | None = Field(default=None, min_length=6, max_length=128, pattern=r'^[A-Za-z0-9_\-]+$')
    source_link: str | None = Field(default=None, max_length=256)
    verification_status: VerificationStatus = 'manual_lab_id'
    verification_method: VerificationMethod = 'admin_manual_override'
    verification_source: str = Field(default='admin_direct_input', max_length=128)
    status: Literal['active', 'pending', 'revoked'] = 'active'
    max_devices: int = Field(default=2, ge=1, le=10)
    notes: str | None = Field(default=None, max_length=256)
    resolve_identity: bool = False
    public_only: bool = False

    @field_validator('locket_id')
    @classmethod
    def validate_locket_id_or_link(cls, value: str) -> str:
        from urllib.parse import unquote, urlsplit
        import re

        candidate = value.strip()
        if not candidate:
            raise ValueError('locket_id must not be empty')
        if '://' in candidate or '/' in candidate:
            link = urlsplit(candidate if '://' in candidate else 'https://' + candidate)
            allowed_hosts = {
                'locket.cam',
                'www.locket.cam',
                'locket.camera',
                'www.locket.camera',
                'locketcamera.com',
                'www.locketcamera.com',
            }
            if link.scheme not in ('http', 'https') or link.netloc.lower() not in allowed_hosts:
                raise ValueError('Invalid Locket share URL host or scheme')
            path_seg = unquote(link.path.strip('/')).removeprefix('@')
            if not path_seg or '/' in path_seg or not re.fullmatch(ACCOUNT_ID_REGEX, path_seg):
                raise ValueError('Invalid Locket username or identifier in URL path')
            return candidate
        cleaned = candidate.removeprefix('@')
        if not re.fullmatch(ACCOUNT_ID_REGEX, cleaned):
            raise ValueError('Invalid Locket ID or username format')
        return candidate

    @field_validator('username', 'firebase_uid', mode='before')
    @classmethod
    def empty_optional_to_none(cls, value):
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @field_validator('expires_date', mode='before')
    @classmethod
    def parse_expiry(cls, value):
        return normalize_expiry(value)

    @field_validator('expires_date')
    @classmethod
    def future_date(cls, value: datetime) -> datetime:
        if value <= datetime.now(timezone.utc):
            raise ValueError('expires_date must be in the future')
        return value


class AccountOutput(BaseModel):
    locket_id: str
    expires_date: AwareDatetime
    status: EntitlementStatus = 'active'
    username: str | None = None
    invite_token: str | None = None
    firebase_uid: str | None = None
    source_link: str | None = None
    verification_status: VerificationStatus = 'manual_lab_id'
    verification_method: VerificationMethod = 'admin_manual_override'
    verification_source: str = 'admin_direct_input'
    identity_lookup_source: str | None = None
    identity_lookup_at: AwareDatetime | None = None
    uid_resolved_at: AwareDatetime | None = None
    uid_resolution_source: str | None = None
    resolution_status: str | None = None
    uid_resolution_status: UidResolutionStatus = 'not_found'
    uid_source: UidSource = 'none'
    uid_assurance: UidAssurance = 'none'
    grant_basis: str | None = None
    grant_status_label: str = 'Not Granted'
    grant_reason: str | None = None
    result_code: AccountResultCode | None = None
    max_devices: int = 2
    active_devices: int = 0
    activated_at: AwareDatetime | None = None
    revoked_at: AwareDatetime | None = None
    revoke_reason: str | None = None
    notes: str | None = None
    updated_at: AwareDatetime | None = None


class IdentityResolutionOutput(BaseModel):
    status: IdentityResolutionStatus
    normalized_id: str
    input_kind: Literal['firebase_uid', 'locket_link', 'handle', 'custom_id', 'invalid']
    username: str | None = None
    invite_token: str | None = None
    firebase_uid: str | None = None
    source_link: str | None = None
    uid_verified: bool = False
    verification_status: VerificationStatus = 'unverified_handle'
    verification_method: VerificationMethod = 'link_handle_only'
    verification_source: str = 'none'
    identity_lookup_source: str | None = None
    identity_lookup_at: AwareDatetime | None = None
    uid_resolved_at: AwareDatetime | None = None
    uid_resolution_source: str | None = None
    uid_resolution_status: UidResolutionStatus = 'not_found'
    uid_source: UidSource = 'none'
    uid_assurance: UidAssurance = 'none'
    result_code: AccountResultCode = 'UID_NOT_FOUND'
    message: str


class PublicLookupOutput(BaseModel):
    exists: bool


class AdminAccountLookupOutput(BaseModel):
    exists: bool
    normalized_query: str
    input_kind: Literal['firebase_uid', 'locket_link', 'handle', 'custom_id']
    username: str | None = None
    internal_identifier: str | None = None
    firebase_uid: str | None = None
    uid_verified: bool = False
    verification_status: VerificationStatus = 'unverified_handle'
    verification_method: VerificationMethod = 'link_handle_only'
    verification_source: str = 'format_inspection_only'
    entitlement_status: EntitlementStatus | None = None
    expires_date: AwareDatetime | None = None
    updated_at: AwareDatetime | None = None
    message: str


class LinkVerifyInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    raw_input: str = Field(min_length=1, max_length=256)


class LinkVerifyOutput(BaseModel):
    valid_format: bool
    input_kind: Literal['firebase_uid', 'locket_link', 'handle', 'custom_id', 'invalid']
    extracted_identifier: str | None = None
    extracted_username: str | None = None
    normalized_link: str | None = None
    exists_in_db: bool = False
    resolved_identifier: str | None = None
    resolved_firebase_uid: str | None = None
    entitlement_status: EntitlementStatus | None = None
    expires_date: AwareDatetime | None = None
    updated_at: AwareDatetime | None = None
    uid_verified: bool = False
    verification_status: VerificationStatus = 'unverified_handle'
    verification_method: VerificationMethod = 'link_handle_only'
    verification_source: str = 'format_inspection_only'
    message: str


class RevokeAccountInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    reason: str = Field(default='Revoked by administrator', min_length=1, max_length=256)


class ActivateAccountInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    expires_date: AwareDatetime | None = None

    @field_validator('expires_date', mode='before')
    @classmethod
    def parse_optional_expiry(cls, value):
        if value is None:
            return None
        return normalize_expiry(value)


class LabGoldFeatures(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    max_video_duration_seconds: int = Field(default=0, ge=0, le=60)
    enable_private_posts: bool = False
    unlocked_filters: bool = False
    camera_filters_enabled: bool = False
    holiday_effects_enabled: bool = False
    unlocked_all_filters: bool = False


DEFAULT_ACTIVE_GOLD_FEATURES: dict[str, int | bool] = {
    'max_video_duration_seconds': 60,
    'enable_private_posts': True,
    'unlocked_filters': True,
    'camera_filters_enabled': True,
    'holiday_effects_enabled': True,
    'unlocked_all_filters': True,
}


class DeviceCreateInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    locket_id: AccountId
    device_name: str = Field(min_length=1, max_length=64, pattern=r'^[A-Za-z0-9 _.\-()]+$')
    ios_version: str = Field(default='18.0', min_length=1, max_length=24, pattern=r'^[0-9A-Za-z._\-]+$')


class DeviceOutput(BaseModel):
    device_id: str
    locket_id: str
    device_name: str
    ios_version: str
    token_prefix: str
    device_token: str | None = None
    status: Literal['active', 'revoked']
    created_at: AwareDatetime
    last_seen_at: AwareDatetime | None = None
    revoked_at: AwareDatetime | None = None


class ProfileTicketInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    mode: Literal['default', 'dns_only', 'lab_ca', 'scoped_lab'] = 'scoped_lab'
    ttl_seconds: int = Field(default=300, ge=30, le=900)


class ProfileTicketOutput(BaseModel):
    download_ticket: str
    device_id: str
    locket_id: str
    mode: Literal['default', 'dns_only', 'lab_ca', 'scoped_lab']
    expires_at: AwareDatetime
    download_url: str


class TestResultInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    scenario: str = Field(min_length=1, max_length=128)
    locket_id: AccountId | None = None
    device_id: str | None = Field(default=None, max_length=64)
    dns_verified: bool = False
    tls_verified: bool = False
    mock_entitlement_active: bool = False
    normal_features_intact: bool = False
    ui_gold_displayed: bool = False
    functional_gold_authorized: bool = False
    blocker_reason: str | None = Field(default=None, max_length=512)
    evidence_source: Literal['backend_lab', 'authorized_ios_build', 'official_subscription'] = 'backend_lab'
    evidence_reference: str | None = Field(default=None, min_length=1, max_length=512)
    observed_client_state: str = Field(min_length=1, max_length=512)
    verdict: Literal['VERIFIED', 'PARTIALLY_VERIFIED', 'NOT_VERIFIED', 'FAILED', 'BLOCKED'] = 'NOT_VERIFIED'


def subscriber_response(account_id: str, account: dict | None, now: datetime | None = None) -> dict:
    """Build RevenueCat-compatible CustomerInfo response strictly from verified database state."""
    now = now if now is not None else datetime.now(timezone.utc)
    status, expiry = compute_entitlement_status(account, now)
    active = (status == 'active' and expiry is not None)
    entitlement_expires = expiry.isoformat().replace('+00:00', 'Z') if active and expiry else None

    record = account or {}
    trust_level = record.get('payment_trust_level')
    transaction_id = record.get('store_transaction_id')
    has_transaction = bool(transaction_id and trust_level in {'lab_simulated_jws', 'x5c_chain_verified', 'webhook_authenticated'})
    product_id = record.get('product_identifier') or 'lab_gold'
    now_str = now.isoformat().replace('+00:00', 'Z')
    purchase_str = None
    if has_transaction and isinstance(record.get('purchase_date'), datetime):
        purchase_str = account['purchase_date'].astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')

    grace_str = None
    if active and isinstance(account, dict) and account.get('grace_period_expires_date') is not None:
        try:
            grace_dt = normalize_expiry(account['grace_period_expires_date'])
            grace_str = grace_dt.isoformat().replace('+00:00', 'Z')
        except (ValueError, TypeError):
            grace_str = None

    now_ms = int(now.timestamp() * 1000)

    entitlement = {
        'expires_date': entitlement_expires,
        'grace_period_expires_date': grace_str,
        'product_identifier': product_id,
        'purchase_date': purchase_str,
        'original_purchase_date': purchase_str,
    } if active else None

    subscriptions = {}
    if active and has_transaction:
        subscriptions[product_id] = {
            'expires_date': entitlement_expires,
            'purchase_date': purchase_str,
            'is_sandbox': record.get('payment_environment') != 'Production',
            'store': record.get('payment_store') or 'lab',
            'store_transaction_id': transaction_id,
        }

    subscriber_attributes = {
        '$badge': {'value': 'locket_gold', 'updated_at_ms': now_ms},
        'profile_badge': {'value': 'locket_gold', 'updated_at_ms': now_ms},
        'gold_badge': {'value': 'true', 'updated_at_ms': now_ms},
    } if active else {}
    if active and purchase_str:
        for name in ('gold_since', '$gold_since', 'gold_member_since'):
            subscriber_attributes[name] = {'value': purchase_str, 'updated_at_ms': now_ms}
    if active and isinstance(account, dict):
        wf = account.get('widget_frame')
        if isinstance(wf, dict) and wf.get('frame_id'):
            subscriber_attributes['widget_frame'] = {'value': str(wf.get('frame_id')), 'updated_at_ms': now_ms}
        cs = account.get('caption_style')
        if isinstance(cs, dict) and cs.get('text'):
            subscriber_attributes['caption_text'] = {'value': str(cs.get('text')), 'updated_at_ms': now_ms}

    return {
        'request_date': now_str,
        'request_date_ms': now_ms,
        'subscriber': {
            'aliases': [account_id],
            'app_user_id': account_id,
            'original_app_user_id': account_id,
            'original_application_version': None,
            'non_subscriptions': {},
            'other_purchases': {},
            'first_seen': now_str,
            'last_seen': now_str,
            'entitlements': {
                'Gold': entitlement,
                'gold': dict(entitlement),
                'locket_gold': dict(entitlement),
                'profile_badge': dict(entitlement),
                'pro': dict(entitlement),
            } if active and entitlement else {},
            'subscriber_attributes': subscriber_attributes,
            'subscriptions': subscriptions,
            'management_url': None,
            'original_purchase_date': purchase_str,
        },
    }


DEFAULT_INVITE_CODE = 'COC-CON6EMEYG'

GOLD_PACKAGES_CATALOG = [
    {
        'id': 'pkg_lifetime',
        'code': 'LIFETIME',
        'name': 'Gói Gold Lab dài hạn',
        'price': 0,
        'original_price': 599000,
        'duration_days': 9999,
        'badge': '9.999 ngày',
        'features': [
            'Quay & đăng video khoảnh khắc dài 60 giây',
            'Mở khóa toàn bộ nhãn dán & bộ lọc cao cấp',
            'Đăng khoảnh khắc riêng tư & Huy hiệu Locket Gold',
            'Đổi khung viền widget & Studio Caption màu Gradient',
        ],
    },
    {
        'id': 'pkg_1_year',
        'code': '1_YEAR',
        'name': 'Gói Locket Gold 1 Năm',
        'price': 0,
        'original_price': 399000,
        'duration_days': 365,
        'badge': 'Ưu đãi lớn',
        'features': [
            'Quay & đăng video khoảnh khắc dài 60 giây',
            'Tự động gia hạn không gián đoạn dịch vụ',
            'Tùy biến khung viền widget & Caption màu',
            'Bảo hành xuyên suốt 365 ngày',
        ],
    },
    {
        'id': 'pkg_1_month',
        'code': '1_MONTH',
        'name': 'Gói Locket Gold 1 Tháng',
        'price': 0,
        'original_price': 79000,
        'duration_days': 30,
        'badge': 'Tiết kiệm',
        'features': [
            'Quay & đăng video khoảnh khắc dài 60 giây',
            'Mở khóa toàn bộ nhãn dán & biểu tượng cảm xúc',
            'Đổi khung viền widget & Caption màu',
        ],
    },
]

GOLD_FRAMES_CATALOG = [
    {'frame_id': 'frame_royal_gold', 'name': 'Hoàng Gia Gold', 'category': 'luxury', 'badge': 'VIP Gold', 'colors': ['#FFE066', '#D97706']},
    {'frame_id': 'frame_sukuna', 'name': 'Sukuna Domain', 'category': 'cyber', 'badge': 'Anime Hot', 'colors': ['#ED213A', '#93291E']},
    {'frame_id': 'frame_nezuko', 'name': 'Nezuko Pink', 'category': 'cute', 'badge': 'Cute', 'colors': ['#FF758C', '#FF7EB3']},
    {'frame_id': 'frame_hello_kitty', 'name': 'Hello Kitty Kawaii', 'category': 'cute', 'badge': 'Kawaii', 'colors': ['#F857A6', '#FF5858']},
    {'frame_id': 'frame_cyberpunk', 'name': 'Cyberpunk Neon', 'category': 'cyber', 'badge': 'Cyber', 'colors': ['#8A2387', '#E94057']},
    {'frame_id': 'frame_rose_luxury', 'name': 'Rosé Luxury', 'category': 'luxury', 'badge': 'Luxury', 'colors': ['#FA709A', '#FEE140']},
    {'frame_id': 'frame_20_10', 'name': 'Lễ Hội 20/10', 'category': 'holiday', 'badge': 'Lễ Hội', 'colors': ['#8E2DE2', '#4A00E0']},
    {'frame_id': 'frame_shin', 'name': 'Shin Cậu Bé Bút Chì', 'category': 'cute', 'badge': 'Fun', 'colors': ['#11998E', '#38EF7D']},
]

GOLD_CAPTION_PALETTES = [
    {'name': 'Hoàng Gia Gold', 'colors': ['#FFE066', '#D97706'], 'text_color': '#1C1C1E'},
    {'name': 'Cyberpunk', 'colors': ['#8A2387', '#E94057'], 'text_color': '#FFFFFF'},
    {'name': 'Đại Dương Xanh', 'colors': ['#00C0FF', '#42E695'], 'text_color': '#FFFFFF'},
    {'name': 'Rosé Luxury', 'colors': ['#FF758C', '#FF7EB3'], 'text_color': '#FFFFFF'},
    {'name': 'Ngọc Lục Bảo', 'colors': ['#11998E', '#38EF7D'], 'text_color': '#FFFFFF'},
    {'name': 'Tím Quyền Lực', 'colors': ['#8E2DE2', '#4A00E0'], 'text_color': '#FFFFFF'},
    {'name': 'Đen Nhám', 'colors': ['#232526', '#414345'], 'text_color': '#FFFFFF'},
    {'name': 'Cực Quang', 'colors': ['#00F260', '#0575E6'], 'text_color': '#FFFFFF'},
    {'name': 'Hoàng Hôn Hồng', 'colors': ['#FA709A', '#FEE140'], 'text_color': '#1C1C1E'},
    {'name': 'Midnight Blue', 'colors': ['#0F2027', '#2C5364'], 'text_color': '#FFFFFF'},
    {'name': 'Candy Mint', 'colors': ['#D4FC79', '#96E6A1'], 'text_color': '#1C1C1E'},
    {'name': 'Vampire Red', 'colors': ['#ED213A', '#93291E'], 'text_color': '#FFFFFF'},
    {'name': 'Lavender Dream', 'colors': ['#667EEA', '#764BA2'], 'text_color': '#FFFFFF'},
    {'name': 'Citrus Fresh', 'colors': ['#F7971E', '#FFD200'], 'text_color': '#1C1C1E'},
    {'name': 'Neon Cyan', 'colors': ['#00F0FF', '#0072FF'], 'text_color': '#FFFFFF'},
    {'name': 'Cherry Blossom', 'colors': ['#F857A6', '#FF5858'], 'text_color': '#FFFFFF'},
]

GOLD_TRENDING_CAPTIONS = [
    {'category': 'Bá Khí & Triệu View', 'text': 'Siêu cấp bá khí', 'icon': '🔥', 'colors': ['#F12711', '#F5AF19'], 'text_color': '#FFFFFF'},
    {'category': 'Bá Khí & Triệu View', 'text': 'Đẹp trai có gì sai', 'icon': '👑', 'colors': ['#FFE066', '#D97706'], 'text_color': '#1C1C1E'},
    {'category': 'Bá Khí & Triệu View', 'text': 'Oách xà lách', 'icon': '✨', 'colors': ['#11998E', '#38EF7D'], 'text_color': '#FFFFFF'},
    {'category': 'Gen Z & Hài Hước', 'text': 'Ủa alo', 'icon': '📞', 'colors': ['#4E54C8', '#8F94FB'], 'text_color': '#FFFFFF'},
    {'category': 'Gen Z & Hài Hước', 'text': 'Mắc cỡ quá hai ơi', 'icon': '🫣', 'colors': ['#F857A6', '#FF5858'], 'text_color': '#FFFFFF'},
    {'category': 'Tình Cảm & Thả Thính', 'text': 'Yeuu Emm', 'icon': '💖', 'colors': ['#FF758C', '#FF7EB3'], 'text_color': '#FFFFFF'},
    {'category': 'Tình Cảm & Thả Thính', 'text': 'Yeuu Anhh', 'icon': '💙', 'colors': ['#00C0FF', '#42E695'], 'text_color': '#FFFFFF'},
    {'category': 'Đi Làm & Deadline', 'text': 'Deadline dí tụt quần', 'icon': '🔥', 'colors': ['#FF512F', '#DD2476'], 'text_color': '#FFFFFF'},
    {'category': 'Đi Làm & Deadline', 'text': 'Tiền đâu mà tiêu', 'icon': '💸', 'colors': ['#0BA360', '#3CBA92'], 'text_color': '#FFFFFF'},
]


class GoldActivateInviteInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: str = Field(min_length=1, max_length=256)
    package_code: Literal['LIFETIME', '1_YEAR', '1_MONTH'] = 'LIFETIME'
    invite_code: str = Field(min_length=2, max_length=64)


class GoldCustomizeInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    username: str = Field(min_length=1, max_length=256)
    frame_id: str | None = Field(default=None, max_length=64)
    caption_text: str | None = Field(default=None, max_length=120)
    caption_icon: str | None = Field(default=None, max_length=8)
    caption_colors: list[str] | None = Field(default=None, max_length=3)
    caption_text_color: str | None = Field(default=None, max_length=16)


class InviteCreateInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    code: str | None = Field(default=None, max_length=32)
    max_uses: int = Field(default=10, ge=1, le=100000)
    note: str = Field(default='', max_length=128)
