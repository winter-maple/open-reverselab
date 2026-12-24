"""Data models and proxy handler helpers for ReverseLab Proxy Pool."""

from __future__ import annotations

import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from reverselab_core.http_safety import StrictProxyHandler, ssl_context

_DEFAULT_PORTS = {"http": 8080, "https": 443, "socks4": 1080, "socks5": 1080, "socks5h": 1080}
DEFAULT_TEST_URL = "https://httpbin.org/ip"
MAX_SOURCE_BYTES = 16 * 1024 * 1024  # 16 MiB cap for local files and remote API feeds
_MAX_VALIDATE_BODY_BYTES = 4096

_ssl_context = ssl_context
_StrictProxyHandler = StrictProxyHandler


class _MissingDependencyError(RuntimeError):
    """Raised when an optional proxy transport dependency (e.g. httpx[socks]) is missing."""


@dataclass
class Proxy:
    url: str          # protocol://[user:pass@]host:port
    protocol: str = ""  # http, https, socks4, socks5, socks5h
    host: str = ""
    port: int = 0
    source_id: str = ""
    latency_ms: float = 0.0
    anon_level: str = "unknown"
    country: str = ""
    last_checked: float = 0.0
    failures: int = 0
    last_failure: float = 0.0

    def __post_init__(self):
        if any(ch in self.url for ch in ("\r", "\n", "\x00")):
            raise ValueError("proxy URL must not contain control characters")
        if isinstance(self.port, bool):
            raise ValueError(f"invalid proxy port: {self.port!r}")
        raw = self.url.strip()
        if not self.protocol or not self.host or not self.port or "://" not in raw:
            parse_target = raw if "://" in raw else f"{self.protocol or 'http'}://{raw}"
            parsed = urllib.parse.urlsplit(parse_target)
            if not self.protocol:
                self.protocol = (parsed.scheme or "http").lower()
            else:
                self.protocol = self.protocol.lower()
            if not self.host:
                self.host = parsed.hostname or ""
            if not self.port:
                try:
                    parsed_port = parsed.port
                except ValueError as exc:
                    raise ValueError(f"invalid proxy port in {self.url!r}") from exc
                self.port = parsed_port or _DEFAULT_PORTS.get(self.protocol, 8080)
            if "://" not in raw and self.host:
                host_part = (
                    f"[{self.host}]"
                    if ":" in self.host and not self.host.startswith("[")
                    else self.host
                )
                if parsed.username is not None:
                    creds = (
                        parsed.username
                        if parsed.password is None
                        else f"{parsed.username}:{parsed.password}"
                    )
                    self.url = f"{self.protocol}://{creds}@{host_part}:{self.port}"
                else:
                    self.url = f"{self.protocol}://{host_part}:{self.port}"
            elif raw != self.url:
                self.url = raw
        else:
            self.protocol = self.protocol.lower()
            if raw != self.url:
                self.url = raw
        if isinstance(self.port, bool):
            raise ValueError(f"invalid proxy port: {self.port!r}")
        try:
            port_num = int(self.port)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid proxy port: {self.port!r}") from exc
        if not (1 <= port_num <= 65535):
            raise ValueError(f"proxy port out of range (1-65535): {port_num}")
        self.port = port_num

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Proxy:
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    @property
    def is_socks(self) -> bool:
        return self.protocol in ("socks4", "socks5", "socks5h")

    @property
    def alive(self) -> bool:
        return self.latency_ms > 0


def _urllib_proxy_handler(proxy: Proxy) -> urllib.request.ProxyHandler:
    """Build a ProxyHandler for urllib that routes both HTTP and HTTPS strictly through an HTTP proxy."""
    if proxy.is_socks:
        raise ValueError(f"urllib ProxyHandler does not support {proxy.protocol} proxies")
    proxy_url = proxy.url if "://" in proxy.url else f"{proxy.protocol}://{proxy.host}:{proxy.port}"
    return _StrictProxyHandler({"http": proxy_url, "https": proxy_url})
