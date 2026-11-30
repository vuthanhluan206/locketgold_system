"""Bounded requests and throttling with explicitly trusted proxy addresses."""
import asyncio
from ipaddress import ip_address, ip_network
import secrets
import time

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import get_settings

MAX_BODY = 8192
MAX_PROXY_BODY = 50 * 1024 * 1024


def is_trusted_proxy_peer(scope) -> bool:
    peer = scope['client'][0] if scope.get('client') else ''
    if not peer:
        return False
    try:
        address = ip_address(peer)
        return any(address in ip_network(cidr) for cidr in get_settings().trusted_proxy_cidrs)
    except ValueError:
        return False


def effective_https(scope, headers: Headers) -> bool:
    if scope.get('scheme') == 'https':
        return True
    if is_trusted_proxy_peer(scope):
        proto = headers.get('x-forwarded-proto', '').split(',')[0].strip().lower()
        if proto == 'https':
            return True
    return False


def client_ip(scope) -> str:
    peer = scope['client'][0] if scope.get('client') else 'unknown'
    try:
        address = ip_address(peer)
        trusted_nets = [ip_network(cidr) for cidr in get_settings().trusted_proxy_cidrs]
        if any(address in net for net in trusted_nets):
            hdrs = Headers(scope=scope)
            cf_ip = hdrs.get('cf-connecting-ip', '').strip()
            if cf_ip:
                return str(ip_address(cf_ip))
            real_ip = hdrs.get('x-real-ip', '').strip()
            if real_ip:
                return str(ip_address(real_ip))
            xff = hdrs.get('x-forwarded-for', '')
            for candidate in reversed([part.strip() for part in xff.split(',') if part.strip()]):
                cand_ip = ip_address(candidate)
                if not any(cand_ip in net for net in trusted_nets):
                    return str(cand_ip)
        return str(address)
    except ValueError:
        return peer


def security_headers(nonce: str, https: bool) -> dict[str, str]:
    headers = {
        'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
        'Content-Security-Policy': (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "img-src 'self'; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ),
    }
    if https:
        headers['Strict-Transport-Security'] = 'max-age=31536000'
    return headers


class RateLimiter:
    def __init__(self, capacity: int = 10000):
        self.buckets = {}
        self.capacity = capacity
        self.next_cleanup = 0.0

    def allow(self, key: tuple, limit: int) -> bool:
        now = time.monotonic()
        if now >= self.next_cleanup:
            self.buckets = {k: v for k, v in self.buckets.items() if v[0] > now}
            self.next_cleanup = now + 60
        bucket = self.buckets.get(key)
        if bucket is None or bucket[0] <= now:
            if bucket is None and len(self.buckets) >= self.capacity:
                return False
            self.buckets[key] = [now + 60, 1]
            return True
        if bucket[1] >= limit:
            return False
        bucket[1] += 1
        return True


class SecurityMiddleware:
    def __init__(self, app):
        self.settings = get_settings()
        self.app = TrustedHostMiddleware(
            app, allowed_hosts=self.settings.allowed_hosts, www_redirect=False,
        )
        self.limiter = RateLimiter()

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        nonce = secrets.token_urlsafe(24)
        scope.setdefault('state', {})['csp_nonce'] = nonce
        headers = Headers(scope=scope)
        https = effective_https(scope, headers)
        path = scope.get('path', '')
        is_proxy = path == '/proxy' or path.startswith('/proxy/')
        is_health_probe = path in {'/api/health', '/api/ready'}

        async def secured_send(message):
            if message['type'] == 'http.response.start':
                resp_hdrs = MutableHeaders(scope=message)
                existing_cc = resp_hdrs.get('cache-control')
                resp_hdrs.update(security_headers(nonce, https))
                if existing_cc:
                    resp_hdrs['Cache-Control'] = existing_cc
            await send(message)

        async def reject(status, detail, retry=False):
            response = JSONResponse(
                {'detail': detail}, status_code=status,
                headers={'Retry-After': '60'} if retry else None,
            )
            await response(scope, receive, secured_send)

        peer_host = scope['client'][0] if scope.get('client') else ''
        is_loopback_probe = is_health_probe and peer_host in {'127.0.0.1', '::1', 'localhost'}
        if self.settings.require_https and not https and not is_loopback_probe:
            return await reject(400, 'HTTPS is required')
        ip = client_ip(scope)
        if not self.limiter.allow((ip, 'all'), 120):
            return await reject(429, 'Too many requests', True)
        if path.rstrip('/') == '/api/admin/login':
            if (not self.limiter.allow((ip, 'login'), 10)
                    or not self.limiter.allow(('global', 'login'), 30)):
                return await reject(429, 'Too many login attempts', True)
        max_body = MAX_PROXY_BODY if is_proxy else MAX_BODY
        max_label = '50 MiB' if is_proxy else '8 KiB'
        body_timeout = 60 if is_proxy else 5
        length = headers.get('content-length')
        if length is not None:
            if not length.isascii() or not length.isdecimal():
                return await reject(400, 'Invalid Content-Length')
            if len(length) > 10 or int(length) > max_body:
                return await reject(413, f'Request body exceeds {max_label}')

        body = bytearray()
        try:
            async with asyncio.timeout(body_timeout):
                while True:
                    message = await receive()
                    if message['type'] == 'http.disconnect':
                        return
                    body.extend(message.get('body', b''))
                    if len(body) > max_body:
                        return await reject(413, f'Request body exceeds {max_label}')
                    if not message.get('more_body', False):
                        break
        except TimeoutError:
            return await reject(408, 'Request body timed out')

        delivered = False

        async def buffered_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {'type': 'http.request', 'body': bytes(body), 'more_body': False}
            return await receive()

        await self.app(scope, buffered_receive, secured_send)
