import json
import os
import re
from functools import lru_cache
from ipaddress import ip_address, ip_network
from typing import Annotated, Any, Literal
from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from .passwords import validate_password_hash

PRODUCTION_DATABASE_NAME = 'locket_manager'


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore', hide_input_in_errors=True)
    app_env: Literal['production', 'staging', 'development', 'test'] = Field(
        default='production',
        validation_alias=AliasChoices('app_env', 'APP_ENV'),
    )
    superadmin_email: str = Field(
        min_length=3,
        max_length=254,
        pattern=r'^[^\s@]+@[^\s@]+\.[^\s@]+$',
        validation_alias=AliasChoices('superadmin_email', 'SUPERADMIN_EMAIL', 'admin_email', 'ADMIN_EMAIL'),
    )
    superadmin_password_hash: SecretStr = Field(
        validation_alias=AliasChoices(
            'superadmin_password_hash',
            'SUPERADMIN_PASSWORD_HASH',
            'admin_password_hash',
            'ADMIN_PASSWORD_HASH',
        )
    )
    mongodb_uri: SecretStr = Field(
        validation_alias=AliasChoices('mongodb_uri', 'MONGODB_URI', 'mongo_uri', 'MONGO_URI')
    )
    mongodb_database: str = 'locket_manager'
    nextdns_id: str = Field(default='', pattern=r'^([a-fA-F0-9]{6})?$')
    doh_server_url: str = Field(default='', max_length=256)
    doh_server_addresses: Annotated[list[str], NoDecode] = Field(default_factory=list)
    lab_mode: Literal['local', 'real_device'] = Field(
        default='local',
        validation_alias=AliasChoices('lab_mode', 'LAB_MODE'),
    )
    lab_dns_target_ip: str = Field(default='127.0.0.1', max_length=64)
    lab_dns_target_ipv6: str = Field(default='', max_length=64)
    root_ca_path: str = ''
    root_ca_pem: str = Field(default='', max_length=65536, repr=False)
    lab_domain: str = Field(default='locketgold.vuthanhluan.bond', max_length=253)
    lab_scoped_domains: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            'mock.lab.vuthanhluan.bond',
            'sub.lab.vuthanhluan.bond',
            'locketgold.vuthanhluan.bond',
        ]
    )
    admin_path: str = Field(default='/admin', pattern=r'^/[A-Za-z0-9_-]{1,64}$')
    allowed_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ['localhost', '127.0.0.1', '[::1]']
    )
    vercel: str = ''
    vercel_url: str = ''
    vercel_project_production_url: str = ''
    vercel_branch_url: str = ''
    require_https: bool = False
    enable_research_proxy: bool = False
    research_proxy_upstream: str = 'http://127.0.0.1:8081'
    session_ttl_seconds: int = Field(default=3600, ge=300, le=86400)
    subscriber_api_token: SecretStr | None = None
    revenuecat_webhook_token: SecretStr | None = None
    revenuecat_app_id: str = ""
    revenuecat_gold_entitlement_id: str = ""
    storekit_root_ca_path: str = Field(
        default='',
        validation_alias=AliasChoices('storekit_root_ca_path', 'STOREKIT_ROOT_CA_PATH'),
    )
    allowed_storekit_bundle_ids: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ['bond.vuthanhluan.locketgold.lab'],
        validation_alias=AliasChoices('allowed_storekit_bundle_ids', 'ALLOWED_STOREKIT_BUNDLE_IDS'),
    )
    turnstile_site_key: str = Field(default='', pattern=r'^[A-Za-z0-9_-]*$', max_length=256)
    turnstile_secret_key: SecretStr = SecretStr('')
    turnstile_hostname: str = ''
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    locket_identity_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)
    locket_identity_max_retries: int = Field(default=2, ge=1, le=5)
    allow_admin_public_uid_grant: bool = Field(
        default=True,
        validation_alias=AliasChoices('allow_admin_public_uid_grant', 'ALLOW_ADMIN_PUBLIC_UID_GRANT'),
    )
    allow_lab_ca_profile: bool = Field(
        default=False,
        validation_alias=AliasChoices('allow_lab_ca_profile', 'ALLOW_LAB_CA_PROFILE'),
    )

    @model_validator(mode='before')
    @classmethod
    def check_legacy_admin_conflicts(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        def _get_ci(keys: tuple[str, ...]):
            for k in keys:
                if k in data and data[k] not in (None, ''):
                    return data[k]
                env_val = os.environ.get(k)
                if env_val not in (None, ''):
                    return env_val
            return None

        sup_email = _get_ci(('superadmin_email', 'SUPERADMIN_EMAIL'))
        leg_email = _get_ci(('admin_email', 'ADMIN_EMAIL'))
        if sup_email and leg_email and str(sup_email).strip().lower() != str(leg_email).strip().lower():
            raise ValueError(
                'Conflicting environment variables: SUPERADMIN_EMAIL and ADMIN_EMAIL differ; unify them in .env'
            )

        def _unwrap(val):
            return val.get_secret_value() if isinstance(val, SecretStr) else str(val)

        sup_hash = _get_ci(('superadmin_password_hash', 'SUPERADMIN_PASSWORD_HASH'))
        leg_hash = _get_ci(('admin_password_hash', 'ADMIN_PASSWORD_HASH'))
        if sup_hash and leg_hash and _unwrap(sup_hash).strip() != _unwrap(leg_hash).strip():
            raise ValueError(
                'Conflicting environment variables: SUPERADMIN_PASSWORD_HASH and ADMIN_PASSWORD_HASH differ'
            )
        return data

    @field_validator('admin_path')
    @classmethod
    def validate_admin_path(cls, value: str) -> str:
        if value in {'/proxy', '/api', '/v1', '/favicon', '/robots'}:
            raise ValueError('ADMIN_PATH conflicts with an application route')
        return value

    @model_validator(mode='after')
    def deployment_hosts(self):
        if self.app_env == 'staging' and self.mongodb_database.strip() == PRODUCTION_DATABASE_NAME:
            raise ValueError(
                f"Staging environment (APP_ENV=staging) is strictly forbidden from using production database "
                f"'{PRODUCTION_DATABASE_NAME}'. Set MONGODB_DATABASE=locket_manager_staging."
            )
        try:
            target_v4 = ip_address(self.lab_dns_target_ip.strip())
            if target_v4.version != 4:
                raise ValueError('LAB_DNS_TARGET_IP must be a valid IPv4 address')
        except ValueError as exc:
            raise ValueError('LAB_DNS_TARGET_IP must be a valid IPv4 address') from exc

        if self.lab_dns_target_ipv6.strip():
            try:
                target_v6 = ip_address(self.lab_dns_target_ipv6.strip())
                if target_v6.version != 6:
                    raise ValueError('LAB_DNS_TARGET_IPV6 must be a valid IPv6 address')
            except ValueError as exc:
                raise ValueError('LAB_DNS_TARGET_IPV6 must be a valid IPv6 address') from exc
        else:
            target_v6 = None

        if self.lab_mode == 'real_device':
            if target_v4.is_loopback or target_v4.is_unspecified:
                raise ValueError(
                    f"Real Device Lab mode (LAB_MODE=real_device) cannot use loopback/unspecified IP "
                    f"'{self.lab_dns_target_ip}' for LAB_DNS_TARGET_IP — a real iPhone outside the VPS would resolve "
                    f"the lab domain to itself! Set LAB_DNS_TARGET_IP to a reachable server IPv4 (e.g. 203.0.113.10)."
                )
            if target_v6 is not None and (target_v6.is_loopback or target_v6.is_unspecified):
                raise ValueError(
                    'Real Device Lab mode (LAB_MODE=real_device) cannot use loopback/unspecified IPv6 for LAB_DNS_TARGET_IPV6.'
                )
            if self.doh_server_url:
                from urllib.parse import urlparse
                doh_host = (urlparse(self.doh_server_url).hostname or '').lower()
                if doh_host in {'localhost', '127.0.0.1', '::1', '[::1]'}:
                    raise ValueError(
                        'Real Device Lab mode (LAB_MODE=real_device) requires a publicly resolvable HTTPS hostname '
                        'in DOH_SERVER_URL, never localhost or 127.0.0.1.'
                    )
                if doh_host in {d.strip().lower() for d in self.lab_scoped_domains}:
                    # Note: Bootstrap rule — if DOH_SERVER_URL hostname is also in SupplementalMatchDomains,
                    # iOS resolves the DoH hostname via normal system DNS first before bootstrapping DoH,
                    # so that hostname MUST have a public DNS A record pointing to LAB_DNS_TARGET_IP.
                    pass
            for addr_str in self.doh_server_addresses:
                addr_obj = ip_address(addr_str)
                if addr_obj.is_loopback or addr_obj.is_unspecified:
                    raise ValueError(
                        'Real Device Lab mode (LAB_MODE=real_device) cannot use loopback/unspecified IP in DOH_SERVER_ADDRESSES.'
                    )
        if self.vercel == '1':
            for host in (self.vercel_url, self.vercel_branch_url):
                if host:
                    if not re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.vercel\.app', host):
                        raise ValueError('Vercel system URL must be an exact vercel.app hostname')
                    if host.lower() not in self.allowed_hosts:
                        self.allowed_hosts.append(host.lower())
            host = self.vercel_project_production_url.lower()
            if re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)*\.vercel\.app', host) and host not in self.allowed_hosts:
                self.allowed_hosts.append(host)
        return self

    @field_validator('trusted_proxy_cidrs', mode='before')
    @classmethod
    def validate_proxy_cidrs(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                cidrs = []
            elif raw.startswith('['):
                cidrs = json.loads(raw)
            else:
                cidrs = [c.strip() for c in raw.split(',') if c.strip()]
        elif isinstance(value, list):
            cidrs = [str(c).strip() for c in value if str(c).strip()]
        else:
            raise ValueError('TRUSTED_PROXY_CIDRS must be a list of CIDRs')
        for network in cidrs:
            ip_network(network)
        return cidrs

    @field_validator('doh_server_addresses', mode='before')
    @classmethod
    def validate_doh_addresses(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                items = []
            elif raw.startswith('['):
                items = json.loads(raw)
            else:
                items = [a.strip() for a in raw.split(',') if a.strip()]
        elif isinstance(value, list):
            items = [str(a).strip() for a in value if str(a).strip()]
        else:
            raise ValueError('DOH_SERVER_ADDRESSES must be a list of IP addresses')
        validated: list[str] = []
        for item in items:
            ip_obj = ip_address(item)
            if str(ip_obj) == '217.15.161.106':
                raise ValueError('Sample file third-party IP 217.15.161.106 is prohibited in DOH_SERVER_ADDRESSES')
            if ip_obj.is_unspecified or ip_obj.is_multicast:
                raise ValueError(f"Invalid DoH server IP address '{item}'")
            validated.append(str(ip_obj))
        return validated

    @field_validator('doh_server_url')
    @classmethod
    def validate_doh_url(cls, value: str) -> str:
        raw = (value or '').strip()
        if not raw:
            return ''
        from urllib.parse import urlparse
        parsed = urlparse(raw)
        if parsed.scheme != 'https':
            raise ValueError('DOH_SERVER_URL must use https:// scheme')
        host = (parsed.hostname or '').lower()
        if not host or not re.fullmatch(r'[a-z0-9.\-\[\]:]+', host):
            raise ValueError('DOH_SERVER_URL must contain a valid hostname')
        if parsed.username or parsed.password or '?' in raw or '#' in raw:
            raise ValueError('DOH_SERVER_URL must not contain credentials, query strings, or fragments')
        forbidden_unverified_doh = {
            'dns.nodns.vn',
            'api.revenuecat.com',
            'revenuecat.com',
            'api.locketcamera.com',
        }
        if host in forbidden_unverified_doh or any(host.endswith('.' + fb) for fb in forbidden_unverified_doh):
            raise ValueError(f"Unverified third-party DoH endpoint '{host}' is prohibited in DOH_SERVER_URL")
        return raw

    @field_validator('lab_scoped_domains', mode='before')
    @classmethod
    def validate_scoped_domains(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith('['):
                items = json.loads(raw)
            else:
                items = [d.strip() for d in raw.split(',') if d.strip()]
        elif isinstance(value, list):
            items = [str(d).strip() for d in value if str(d).strip()]
        else:
            raise ValueError('LAB_SCOPED_DOMAINS must be a list of domain names')
        forbidden = {
            'api.revenuecat.com',
            'revenuecat.com',
            'buy.itunes.apple.com',
            'sandbox.itunes.apple.com',
            'api.locketcamera.com',
        }
        for d in items:
            clean = d.lower()
            if clean in forbidden or any(clean.endswith('.' + fb) for fb in forbidden):
                raise ValueError(f"Third-party domain '{d}' is prohibited in LAB_SCOPED_DOMAINS")
        return items

    @field_validator('allowed_storekit_bundle_ids', mode='before')
    @classmethod
    def validate_storekit_bundle_ids(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return ['bond.vuthanhluan.locketgold.lab']
            items = json.loads(raw) if raw.startswith('[') else [b.strip() for b in raw.split(',') if b.strip()]
        elif isinstance(value, list):
            items = [str(b).strip() for b in value if str(b).strip()]
        else:
            raise ValueError('ALLOWED_STOREKIT_BUNDLE_IDS must be a list of bundle identifiers')
        if not items or any(not re.fullmatch(r'[A-Za-z0-9.-]{3,155}', b) for b in items):
            raise ValueError('Invalid bundle identifier in ALLOWED_STOREKIT_BUNDLE_IDS')
        return items

    @field_validator('subscriber_api_token', 'revenuecat_webhook_token')
    @classmethod
    def validate_subscriber_token(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            raw = value.get_secret_value()
            if not 32 <= len(raw) <= 256 or not raw.isascii() or any(c.isspace() for c in raw):
                raise ValueError('Service and webhook tokens require 32-256 non-whitespace ASCII characters')
        return value

    @model_validator(mode='after')
    def distinct_webhook_credential(self):
        if self.revenuecat_webhook_token and self.revenuecat_webhook_token == self.subscriber_api_token:
            raise ValueError('Webhook authorization must use a separate secret')
        return self

    @field_validator('superadmin_password_hash')
    @classmethod
    def validate_hash(cls, value: SecretStr) -> SecretStr:
        validate_password_hash(value.get_secret_value())
        return value

    @field_validator('superadmin_email')
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()

    @field_validator('mongodb_uri')
    @classmethod
    def validate_uri(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith(('mongodb://', 'mongodb+srv://')):
            raise ValueError('MONGODB_URI must be a MongoDB connection URI')
        return value

    @field_validator('allowed_hosts', mode='before')
    @classmethod
    def validate_hosts(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            raw = value.strip()
            if raw.startswith('['):
                try:
                    hosts = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ValueError('Invalid JSON array in ALLOWED_HOSTS') from exc
            else:
                hosts = [h.strip() for h in raw.split(',') if h.strip()]
        elif isinstance(value, list):
            hosts = [str(h).strip() for h in value if str(h).strip()]
        else:
            raise ValueError('ALLOWED_HOSTS must be a list of hostnames')
        if not hosts or any('*' in host or '://' in host or '/' in host for host in hosts):
            raise ValueError('ALLOWED_HOSTS must contain explicit hostnames and never wildcard (*)')
        return hosts


@lru_cache
def get_settings() -> Settings:
    return Settings()
