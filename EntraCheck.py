#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

Microsoft Entra ID / Office 365 **username existence checker**.

How the check works
-------------------
    POST https://login.microsoftonline.com/common/GetCredentialType?mkt=en-US
         {"username": "someone@example.com"}

The JSON answer contains ``IfExistsResult``:

    0 -> the username exists
    1 -> the username does not exist

No password is ever sent, so this tool cannot authenticate, lock or modify an
account.

Examples
--------
    python EntraCheck.py -u users.txt
    python EntraCheck.py -u users.txt --delay 2-6 -o found.txt
    python EntraCheck.py -u users.txt --proxies proxies.txt --country IL
    python EntraCheck.py -u users.txt --proxies proxies.txt --country IL,US
    python EntraCheck.py -u users.txt --tor --tor-exit-country US
    python EntraCheck.py -firstname dana -lastname cohen -tenantname example.com
"""

from __future__ import annotations

import argparse
import os
import random
import re
import sys
import time
from dataclasses import dataclass
from typing import Optional

try:
    import httpx
except ImportError:  # pragma: no cover
    sys.exit('httpx is required:  pip install httpx')

VERSION = "4.0"

LOGIN_HOST = "https://login.microsoftonline.com"
TOR_PROXY = "socks5h://127.0.0.1:9050"
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"
)
REQUEST_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept": "application/json",
    "Accept-Language": "en-US,en;q=0.9",
    "Origin": LOGIN_HOST,
    "Referer": LOGIN_HOST + "/",
}
PROXY_SCHEMES = ("http://", "https://", "socks5://", "socks5h://", "socks4://")


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"

_use_color = True


def col(code: str, text: str) -> str:
    return f"{code}{text}{C.RESET}" if _use_color else text


def info(message: str) -> None:
    print(message)


def warn(message: str) -> None:
    print(col(C.YELLOW, f"[!] {message}"))


def die(message: str) -> None:
    print(col(C.RED, f"[x] {message}"), file=sys.stderr)
    raise SystemExit(2)


def setup_console() -> None:
    """Make UTF-8 output safe and enable ANSI colours on Windows terminals."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VT
    except Exception:
        pass


def mask(url: str) -> str:
    """Hide proxy credentials before printing a proxy URL."""
    return re.sub(r"//([^/@:]+):([^/@]+)@", r"//\1:***@", url)


def fmt_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


# --------------------------------------------------------------------------- #

def clean_token(value: str) -> str:
    """Strip BOM / zero-width / control characters that break HTTP requests."""
    value = "".join(ch for ch in value if ch.isprintable())
    value = value.replace("\u200e", "").replace("\u200f", "").replace("\ufeff", "")
    return value.strip()


def read_usernames(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        return fh.read().splitlines()


def generate_combinations(firstname: str, lastname: str) -> list[str]:
    first, last = firstname.lower(), lastname.lower()
    combos = [
        first, last, first + last, first + "." + last, last + "." + first,
        last + first, first + last[0], last + first[0], first + last[:2],
        first + last[:3], last + first[:2], last + first[:3],
        first[0] + last[0], last[0] + first[0], last[0] + "." + first,
        first[0] + "." + last, first + "." + last[0], last + "." + first[0],
    ]
    return sorted(set(combos))


def normalize_username(value: str, default_domain: Optional[str]) -> Optional[str]:
    username = clean_token(value).strip("<>\"'")
    if not username or username.startswith("#"):
        return None
    username = username.replace(" ", "")
    if "@" not in username:
        if not default_domain:
            return None
        username = f"{username}@{default_domain}"
    local, _, domain = username.partition("@")
    if not local or "." not in domain:
        return None
    return f"{local}@{domain.lower()}"


def collect_usernames(args: argparse.Namespace) -> list[str]:
    raw: list[str] = []

    if args.user:
        if os.path.isfile(args.user):
            raw.extend(read_usernames(args.user))
        elif "@" in args.user:
            raw.extend(re.split(r"[,\s]+", args.user))
        else:
            die(f"input not found: {args.user}")

    if args.stdin:
        raw.extend(sys.stdin.read().splitlines())

    if args.firstname or args.lastname:
        if not (args.firstname and args.lastname and args.tenantname):
            die("-firstname and -lastname also need -tenantname (the domain part)")
        domain = args.tenantname.strip().lstrip("@").lower()
        raw.extend(
            f"{combo}@{domain}"
            for combo in generate_combinations(args.firstname, args.lastname)
        )

    default_domain = None
    if args.tenantname:
        default_domain = args.tenantname.strip().lstrip("@").lower()

    seen: set[str] = set()
    usernames: list[str] = []
    invalid = 0
    for item in raw:
        if clean_token(item).startswith("#"):
            continue
        username = normalize_username(item, default_domain)
        if username is None:
            if clean_token(item):
                invalid += 1
            continue
        key = username.lower()
        if key in seen:
            continue
        seen.add(key)
        usernames.append(username)

    if invalid:
        warn(f"skipped {invalid} line(s) that are not usable e-mail addresses")
    return usernames


class Delay:
    def __init__(self, low: float, high: float) -> None:
        self.low = low
        self.high = high

    def __call__(self) -> float:
        if self.low == self.high:
            return self.low
        return random.uniform(self.low, self.high)

    def describe(self) -> str:
        if self.low == 0 and self.high == 0:
            return "none"
        if self.low == self.high:
            return f"{self.low:g} s between checks"
        return f"{self.low:g}-{self.high:g} s (random) between checks"


def parse_delay(spec: str) -> Delay:
    match = re.fullmatch(
        r"\s*([0-9]*\.?[0-9]+)\s*(?:-\s*([0-9]*\.?[0-9]+))?\s*[sS]?\s*", spec or ""
    )
    if not match:
        die(f"bad --delay value: {spec!r} (use N or MIN-MAX, e.g. 2 or 1-4)")
    low = float(match.group(1))
    high = float(match.group(2)) if match.group(2) is not None else low
    if high < low:
        low, high = high, low
    if low < 0:
        die("--delay cannot be negative")
    return Delay(low, high)


def parse_codes(spec: str) -> set[int]:
    codes: set[int] = set()
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if not part.isdigit():
            die(f"bad --exists-codes value: {part!r}")
        codes.add(int(part))
    return codes or {0}



# proxy handling
@dataclass
class Proxy:
    url: str
    country: str = ""
    failures: int = 0
    cooldown_until: float = 0.0
    disabled: bool = False


class NoUsableProxy(Exception):
    pass


class ProxyPool:
    def __init__(
        self,
        proxies: list[Proxy],
        strategy: str = "round-robin",
        cooldown: float = 120.0,
        max_failures: int = 3,
    ) -> None:
        self.proxies = list(proxies)
        self.strategy = strategy
        self.cooldown = cooldown
        self.max_failures = max(1, max_failures)
        self._cursor = 0

    def __len__(self) -> int:
        return len(self.proxies)

    def summary(self) -> str:
        if not self.proxies:
            return "direct connection (no proxy)"
        counts: dict[str, int] = {}
        for proxy in self.proxies:
            key = proxy.country or "ANY"
            counts[key] = counts.get(key, 0) + 1
        parts = ", ".join(f"{key}:{value}" for key, value in sorted(counts.items()))
        return f"{len(self.proxies)} proxy(ies) [{parts}], {self.strategy}"

    def pick(self) -> Optional[Proxy]:
        if not self.proxies:
            return None
        while True:
            now = time.time()
            live = [
                p for p in self.proxies
                if not p.disabled and p.cooldown_until <= now
            ]
            if live:
                if self.strategy == "random":
                    return random.choice(live)
                proxy = live[self._cursor % len(live)]
                self._cursor += 1
                return proxy

            pending = [p.cooldown_until for p in self.proxies if not p.disabled]
            if not pending:
                raise NoUsableProxy("every proxy is disabled")
            wait = min(pending) - now
            warn(f"all proxies are cooling down, waiting {max(wait, 0.5):.1f}s")
            time.sleep(max(0.5, wait + 0.2))

    def success(self, proxy: Optional[Proxy]) -> None:
        if proxy is not None:
            proxy.failures = 0

    def failure(self, proxy: Optional[Proxy]) -> None:
        if proxy is None:
            return
        proxy.failures += 1
        if proxy.failures >= self.max_failures:
            proxy.cooldown_until = time.time() + self.cooldown
            proxy.failures = 0
            warn(
                f"proxy {mask(proxy.url)} failed {self.max_failures} time(s), "
                f"cooling down for {self.cooldown:.0f}s"
            )


def load_proxy_file(path: str) -> list[Proxy]:
    if not os.path.isfile(path):
        die(f"proxy file not found: {path}")
    proxies: list[Proxy] = []
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for number, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            country = ""
            match = re.match(r"^([A-Za-z]{2})\s*[|,\t ]\s*(\S.*)$", line)
            if match and match.group(2).startswith(PROXY_SCHEMES):
                country = match.group(1).upper()
                line = match.group(2).strip()
            elif not line.startswith(PROXY_SCHEMES):
                warn(f"{path}:{number}: not a proxy URL, skipped")
                continue

            proxies.append(Proxy(url=line, country=country))
    return proxies


def parse_countries(spec: Optional[str]) -> Optional[set[str]]:
    if not spec:
        return None
    wanted: set[str] = set()
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        value = part.upper()
        if value in ("ANY", "ALL", "*"):
            wanted.add("ANY")
        elif re.fullmatch(r"[A-Z]{2}", value):
            wanted.add(value)
        else:
            die(f"bad --country value: {part!r} (use ISO codes like IL, US)")
    return wanted or None


def filter_proxies(proxies: list[Proxy], wanted: set[str]) -> list[Proxy]:
    if "ANY" in wanted:
        return list(proxies)
    kept = []
    for proxy in proxies:
        if proxy.country and proxy.country in wanted:
            kept.append(proxy)
        elif not proxy.country and "ANY" in wanted:
            kept.append(proxy)
    return kept


def probe_country(proxy: Proxy, timeout: float) -> Optional[str]:
    """Best-effort egress country lookup through a proxy."""
    try:
        with make_client(proxy.url, timeout) as client:
            response = client.get(
                "https://ifconfig.co/country-iso",
                headers={"User-Agent": DEFAULT_UA, "Accept": "text/plain"},
            )
            if response.status_code == 200:
                value = response.text.strip().upper()
                if re.fullmatch(r"[A-Z]{2}", value):
                    return value
    except Exception:
        return None
    return None


def prepare_pool(args: argparse.Namespace) -> ProxyPool:
    wanted = parse_countries(args.country)

    if args.tor and (args.proxy or args.proxies):
        die("--tor cannot be combined with --proxy / --proxies")

    if args.tor:
        proxies = [Proxy(url=TOR_PROXY, country="TOR")]
        if wanted:
            warn("--country does not select Tor exits, use --tor-exit-country IL")
    elif args.proxy:
        proxies = [Proxy(url=args.proxy)]
        if wanted:
            warn("--country is ignored when a single --proxy is used")
            wanted = None
    elif args.proxies:
        proxies = load_proxy_file(args.proxies)
    else:
        proxies = []

    if not proxies:
        if wanted:
            die("--country needs --proxies (a tagged proxy list) or --tor --tor-exit-country")
        return ProxyPool(
            [],
            strategy=args.proxy_strategy,
            cooldown=args.proxy_cooldown,
            max_failures=args.proxy_max_failures,
        )

    if args.verify_geo and not args.tor:
        info(col(C.CYAN, "[i] Verifying proxy egress countries ..."))
        for proxy in proxies:
            actual = probe_country(proxy, min(args.timeout, 20.0))
            if actual is None:
                warn(f"could not verify {mask(proxy.url)}, keeping it as tagged")
                continue
            info(f"    {mask(proxy.url)} -> {actual}")
            if proxy.country and actual != proxy.country:
                warn(
                    f"tag mismatch for {mask(proxy.url)}: "
                    f"tagged {proxy.country}, exits from {actual}"
                )
            proxy.country = actual

    if wanted and not args.tor:
        before = list(proxies)
        proxies = filter_proxies(proxies, wanted)
        if not proxies:
            seen = sorted({p.country or "ANY" for p in before}) or ["none"]
            die(
                f"no proxy matches --country {','.join(sorted(wanted))} "
                f"(loaded {len(before)}, countries: {', '.join(seen)})"
            )

    return ProxyPool(
        proxies,
        strategy=args.proxy_strategy,
        cooldown=args.proxy_cooldown,
        max_failures=args.proxy_max_failures,
    )



# HTTP checking
class TransientError(Exception):
    pass


class ThrottledError(TransientError):
    def __init__(self, retry_after: float) -> None:
        super().__init__(f"throttled by the server (retry after {retry_after:.0f}s)")
        self.retry_after = retry_after


def ensure_socks_support(pool: ProxyPool) -> None:
    """Fail early with a clear message when SOCKS proxies cannot be used."""
    if any(p.url.lower().startswith(("socks5", "socks4")) for p in pool.proxies):
        try:
            import socksio  # noqa: F401
        except ImportError:
            die('SOCKS proxies need socksio:  pip install "httpx[socks]"')


def make_client(proxy_url: Optional[str], timeout: float) -> httpx.Client:
    kwargs: dict = {
        "timeout": httpx.Timeout(timeout, connect=min(10.0, timeout)),
        "follow_redirects": False,
        "http2": False,
    }
    if proxy_url:
        kwargs["proxy"] = proxy_url
    try:
        return httpx.Client(**kwargs)
    except TypeError:
        kwargs.pop("proxy", None)
        if proxy_url:
            kwargs["proxies"] = proxy_url
        return httpx.Client(**kwargs)


@dataclass
class Result:
    username: str
    code: Optional[int] = None
    error: Optional[str] = None
    notes: str = ""


class Checker:
    def __init__(self,pool: ProxyPool,*,timeout: float = 30.0,retries: int = 2,mode: str = "auto",tenant_path: str = "common",max_backoff: float = 30.0,) -> None:
        self.pool = pool
        self.timeout = timeout
        self.retries = max(1, retries)
        self.mode = mode
        self.tenant_path = tenant_path.strip("/") or "common"
        self.max_backoff = max_backoff
        self._clients: dict[str, httpx.Client] = {}
        self._flow_tokens: dict[str, tuple[str, float]] = {}
        ensure_socks_support(self.pool)

    def _client(self, proxy: Optional[Proxy]) -> httpx.Client:
        key = proxy.url if proxy else "<direct>"
        client = self._clients.get(key)
        if client is None:
            client = make_client(proxy.url if proxy else None, self.timeout)
            self._clients[key] = client
        return client

    def close(self) -> None:
        for client in self._clients.values():
            try:
                client.close()
            except Exception:
                pass
        self._clients.clear()
        self._flow_tokens.clear()

    def reset(self) -> None:
        """Drop connections/cookies, e.g. after the Tor circuit changed."""
        self.close()

    # requests

    def _post(self,client: httpx.Client,username: str,flow_token: str = "",) -> dict:
        url = f"{LOGIN_HOST}/{self.tenant_path}/GetCredentialType?mkt=en-US"
        if flow_token:
            payload = {
                "username": username,
                "isOtherIdpSupported": True,
                "checkPhones": False,
                "isRemoteNGCSupported": True,
                "isCookieBannerShown": False,
                "isFidoSupported": True,
                "isQrCodePinSupported": True,
                "originalRequest": "",
                "flowToken": flow_token,
            }
        else:
            payload = {"username": username}

        try:
            response = client.post(url, json=payload, headers=REQUEST_HEADERS)
        except httpx.HTTPError as exc:
            raise TransientError(f"{type(exc).__name__}: {exc}") from exc

        if response.status_code == 429:
            retry_after = 5.0
            header = response.headers.get("Retry-After")
            if header and header.isdigit():
                retry_after = min(float(header), 60.0)
            raise ThrottledError(retry_after)
        if response.status_code >= 400:
            raise TransientError(f"HTTP {response.status_code}")

        try:
            data = response.json()
        except ValueError as exc:
            raise TransientError("response was not JSON") from exc
        if not isinstance(data, dict):
            raise TransientError("unexpected JSON shape")
        return data

    def _flow_token(self, client: httpx.Client, proxy: Optional[Proxy]) -> str:
        """Warm up a login flow and extract its sFT token (fallback mode)."""
        key = proxy.url if proxy else "<direct>"
        cached = self._flow_tokens.get(key)
        if cached and time.time() - cached[1] < 300:
            return cached[0]

        try:
            client.get(LOGIN_HOST + "/", headers={"User-Agent": DEFAULT_UA})
            response = client.get(
                "https://www.office.com/login", headers={"User-Agent": DEFAULT_UA}
            )
            location = response.headers.get("location")
            if not location:
                raise TransientError("office.com did not return a login redirect")
            page = client.get(
                location + "&sso_reload=true", headers={"User-Agent": DEFAULT_UA}
            )
            html = page.text.replace("\\u0026", "&")
            match = re.search(r'"sFT"\s*:\s*"([^"]+)"', html)
            if not match:
                raise TransientError("could not find sFT in the login page")
        except httpx.HTTPError as exc:
            raise TransientError(f"warm-up failed: {exc}") from exc

        token = match.group(1)
        self._flow_tokens[key] = (token, time.time())
        return token

    @staticmethod
    def _notes(data: dict) -> str:
        notes = []
        if data.get("FederationRedirectUrl"):
            notes.append("federated")
        if data.get("IsUnmanaged"):
            notes.append("unmanaged")
        return ", ".join(notes)

    def check(self, username: str) -> Result:
        last_error = ""
        for attempt in range(1, self.retries + 1):
            proxy = self.pool.pick()
            client = self._client(proxy)
            try:
                if self.mode == "flow":
                    token = self._flow_token(client, proxy)
                    data = self._post(client, username, token)
                else:
                    data = self._post(client, username)

                code = as_int(data.get("IfExistsResult"))
                if code is None and self.mode == "auto":
                    token = self._flow_token(client, proxy)
                    data = self._post(client, username, token)
                    code = as_int(data.get("IfExistsResult"))

                if code is None:
                    raise TransientError("response has no IfExistsResult field")

                self.pool.success(proxy)
                return Result(username=username, code=code, notes=self._notes(data))

            except ThrottledError as exc:
                last_error = str(exc)
                self.pool.failure(proxy)
                time.sleep(exc.retry_after)
            except (TransientError, httpx.HTTPError) as exc:
                last_error = str(exc)
                self.pool.failure(proxy)
                if attempt < self.retries:
                    time.sleep(min(self.max_backoff, 1.5 ** attempt))

        return Result(username=username, error=last_error or "unknown error")


def as_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None



# Tor control
def tor_control(args: argparse.Namespace,*,new_identity: bool = False,pin_country: Optional[str] = None,):

    try:
        import stem
        import stem.control
    except ImportError:
        return 'stem is missing (pip install stem)'

    host, separator, port = args.tor_control.rpartition(":")
    if not separator:
        host, port = "127.0.0.1", args.tor_control
    try:
        with stem.control.Controller.from_port(
            address=host, port=int(port)
        ) as controller:
            controller.authenticate(password=args.tor_password or None)
            if pin_country:
                controller.set_conf("ExitNodes", f"{{{pin_country.lower()}}}")
                controller.set_conf("StrictNodes", "1")
            if new_identity:
                controller.signal(stem.Signal.NEWNYM)
        return True
    except Exception as exc:  # noqa: BLE001 - surfaced to the user
        message = str(exc) or type(exc).__name__
        return f"{message} (is the Tor control port open and authenticated?)"


def setup_tor(args: argparse.Namespace) -> None:
    if args.tor_exit_country and not re.fullmatch(r"[A-Za-z]{2}", args.tor_exit_country):
        die("--tor-exit-country must be a two letter code, e.g. IL or US")

    result = tor_control(
        args, new_identity=True, pin_country=args.tor_exit_country
    )

    if result is not True:
        if args.tor_exit_country:
            die(f"could not configure the Tor exit country: {result}")
        warn(f"Tor control unavailable ({result}); continuing without a new identity")
        return

    if not args.tor_exit_country:
        return

    wanted = args.tor_exit_country.upper()
    info(
        col(C.CYAN, f"[i] Tor exit country pinned to {wanted}")
        + col(C.DIM, " (StrictNodes=1, new circuit requested)")
    )

    tor_proxy = Proxy(url=TOR_PROXY)
    deadline = time.time() + 45
    actual: Optional[str] = None
    while time.time() < deadline:
        time.sleep(5)
        actual = probe_country(tor_proxy, 20.0)
        if actual == wanted:
            info(col(C.GREEN, f"[i] verified: Tor is exiting from {actual}"))
            return

    if actual is None:
        warn(
            "could not verify the Tor exit country (probe unreachable); "
            "continuing, StrictNodes still restricts the exits"
        )
    else:
        die(
            f"Tor is exiting from {actual}, not {wanted}; aborting so checks "
            "do not leave from the wrong country"
        )


def probe_tor_ip(timeout: float = 20.0) -> Optional[str]:
    endpoints = (
        ("https://check.torproject.org/api/ip", "json"),
        ("https://ifconfig.co/ip", "text"),
    )
    for url, kind in endpoints:
        try:
            with make_client(TOR_PROXY, timeout) as client:
                response = client.get(
                    url,
                    headers={
                        "User-Agent": DEFAULT_UA,
                        "Accept": "application/json, text/plain",
                    },
                )
                if response.status_code != 200:
                    continue
                if kind == "json":
                    value = str(response.json().get("IP", "")).strip()
                else:
                    value = response.text.strip()
                if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", value):
                    return value
        except Exception:
            continue
    return None


def rotation_due(args: argparse.Namespace, index: int, last_rotation: float) -> bool:
    if args.tor_rotate_minutes > 0:
        if time.time() - last_rotation >= args.tor_rotate_minutes * 60:
            return True
    every = args.tor_new_identity_every
    return every > 0 and index > 1 and (index - 1) % every == 0


def rotate_tor_identity(args: argparse.Namespace,checker,previous_ip: Optional[str],attempts: int = 2,) -> Optional[str]:
    """Ask Tor for a new circuit and confirm the exit IP actually changed."""
    for _ in range(attempts):
        result = tor_control(args, new_identity=True)
        if result is not True:
            warn(f"could not request a new Tor circuit: {result}")
            return previous_ip

        checker.reset()
        time.sleep(3)

        new_ip: Optional[str] = None
        deadline = time.time() + 25
        while time.time() < deadline:
            new_ip = probe_tor_ip()
            if new_ip is not None:
                break
            time.sleep(3)

        if new_ip is None:
            warn("could not confirm the new Tor exit IP; continuing")
            return previous_ip

        if new_ip != previous_ip:
            info(
                col(C.CYAN, f"[i] Tor exit IP rotated: {previous_ip or '?'} -> {new_ip}")
            )
            return new_ip

        warn(f"Tor reused exit IP {new_ip}, requesting another circuit")

    warn(f"Tor keeps reusing exit IP {previous_ip}; continuing with it")
    return previous_ip


# output

class OutputFile:
    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)

        self.seen: set[str] = set()
        if os.path.isfile(self.path):
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    value = line.strip()
                    if value:
                        self.seen.add(value.lower())
        self.already_present = len(self.seen)
        self.added = 0
        self._fh = open(self.path, "a", encoding="utf-8")

    def add(self, username: str) -> bool:
        key = username.lower()
        if key in self.seen:
            return False
        self.seen.add(key)
        self.added += 1
        self._fh.write(username + "\n")
        self._fh.flush()
        return True

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass



# command line

EXAMPLES = """examples:
  python EntraCheck.py -u users.txt
  python EntraCheck.py -u users.txt --delay 2-6 -o found.txt
  python EntraCheck.py -u users.txt --proxies proxies.txt --country IL
  python EntraCheck.py -u users.txt --proxies proxies.txt --country IL,US
  python EntraCheck.py -u users.txt --tor --tor-exit-country US
  python EntraCheck.py -firstname dana -lastname cohen -tenantname example.com
"""


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="EntraCheck.py",
        description=(
            "Check which Microsoft Entra ID / Office 365 usernames exist.\n"
            "Only GetCredentialType is called: no password and no authentication."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=EXAMPLES,
    )

    source = parser.add_argument_group("input")
    source.add_argument(
        "-u", "-user", "--user", dest="user", metavar="FILE|EMAIL",
        help="username, comma separated usernames, or a file with one per line",
    )
    source.add_argument(
        "--stdin", action="store_true", help="also read usernames from stdin"
    )
    source.add_argument("-firstname", "--firstname", dest="firstname", help="first name for generated combinations")
    source.add_argument("-lastname", "--lastname", dest="lastname", help="last name for generated combinations")
    source.add_argument(
        "-tenantname", "--tenantname", dest="tenantname", metavar="DOMAIN",
        help="domain appended to generated combinations (e.g. example.com)",
    )

    checking = parser.add_argument_group("checking")
    checking.add_argument(
        "--delay", default="1-3", metavar="N|MIN-MAX",
        help="seconds to wait between usernames: 2, 0.5-4, or 0 (default: 1-3)",
    )
    checking.add_argument("--timeout", type=float, default=30.0, help="request timeout in seconds (default: 30)")
    checking.add_argument("--retries", type=int, default=2, help="attempts per username (default: 2)")
    checking.add_argument(
        "--mode", choices=["auto", "minimal", "flow"], default="auto",
        help="minimal = plain request, flow = warm up a login flow token first,\n"
             "auto = minimal then flow as fallback (default: auto)",
    )
    checking.add_argument(
        "--tenant-path", default="common", metavar="PATH",
        help="tenant used in the request path (default: common)",
    )
    checking.add_argument(
        "--exists-codes", default="0", metavar="CODES",
        help="IfExistsResult values that mean 'exists' (default: 0)",
    )

    network = parser.add_argument_group("network / geography")
    network.add_argument("--proxy", metavar="URL", help="single proxy URL")
    network.add_argument("--proxies", metavar="FILE", help="proxy list with country tags")
    network.add_argument(
        "--country", metavar="IL[,US]", help="only use proxies tagged IL, US, ... (ANY = any country)"
    )
    network.add_argument(
        "--proxy-strategy", choices=["round-robin", "random"], default="round-robin",
        help="how to rotate proxies (default: round-robin)",
    )
    network.add_argument("--proxy-cooldown", type=float, default=120.0, help="seconds a failing proxy is paused (default: 120)")
    network.add_argument("--proxy-max-failures", type=int, default=3, help="failures before a proxy is paused (default: 3)")
    network.add_argument("--verify-geo", action="store_true", help="look up each proxy's real exit country before use")
    network.add_argument("--tor", action="store_true", help="send everything through socks5h://127.0.0.1:9050")
    network.add_argument("--tor-control", default="127.0.0.1:9051", metavar="HOST:PORT", help="Tor control port (default: 127.0.0.1:9051)")
    network.add_argument("--tor-password", default=None, help="Tor control password, if any")
    network.add_argument("--tor-exit-country", default=None, metavar="CC", help="pin Tor exit nodes to a country, e.g. IL")
    network.add_argument("--tor-new-identity-every", type=int, default=0, metavar="N", help="request a new Tor circuit (new exit IP) every N checks (default: off)")
    network.add_argument("--tor-rotate-minutes", type=float, default=0.0, metavar="MIN", help="request a new Tor circuit (new exit IP) every MIN minutes (default: off)")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--output", default="existing-users.txt", metavar="FILE", help="where existing users are written (default: existing-users.txt)")
    output.add_argument("--only-existing", action="store_true", help="do not print usernames that were not found")
    output.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    output.add_argument("--dry-run", action="store_true", help="validate the configuration and exit without sending requests")
    output.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    # accepted for compatibility with the old script
    parser.add_argument("-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-proxytor", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-password", dest="password_legacy", help=argparse.SUPPRESS)

    return parser.parse_args(argv)



def print_config(args: argparse.Namespace, usernames: list[str],pool: ProxyPool,delay: Delay,) -> None:
    info(col(C.CYAN, "[i] Configuration"))
    info(f"    usernames : {len(usernames)}")
    info(f"    mode      : {args.mode} (tenant path: {args.tenant_path})")
    info(f"    delay     : {delay.describe()}")
    info(f"    network   : {pool.summary()}")
    info(f"    output    : {os.path.abspath(args.output)}")


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    setup_console()

    global _use_color
    _use_color = (
        not args.no_color
        and os.environ.get("NO_COLOR") is None
        and sys.stdout.isatty()
    )

    if args.proxytor:
        args.tor = True
    if args.password_legacy:
        warn("password authentication was removed; --password is ignored")

    if args.tor_rotate_minutes < 0:
        die("--tor-rotate-minutes cannot be negative")
    if args.tor_new_identity_every < 0:
        die("--tor-new-identity-every cannot be negative")
    if not args.tor and (args.tor_rotate_minutes or args.tor_new_identity_every):
        warn("--tor-rotate-minutes / --tor-new-identity-every only apply with --tor")

    delay = parse_delay(args.delay)
    exists_codes = parse_codes(args.exists_codes)

    usernames = collect_usernames(args)
    if not usernames:
        die("no usernames to check (use -u FILE, -u EMAIL, or --stdin)")

    pool = prepare_pool(args)
    ensure_socks_support(pool)

    info(
        col(C.BOLD, f"EntraCheck {VERSION}")
        + "  "
        + col(C.DIM, "existence check only - no passwords, no authentication")
    )
    print_config(args, usernames, pool, delay)

    if args.dry_run:
        info(col(C.GREEN, "\n[i] Dry run: configuration is valid, no requests sent"))
        return 0

    if args.tor:
        setup_tor(args)

    checker = Checker(pool,timeout=args.timeout,retries=args.retries,mode=args.mode,tenant_path=args.tenant_path,)
    output = OutputFile(args.output)

    total = len(usernames)
    found = missing = unknown = errors = 0
    started = time.time()
    rotating = args.tor and (
        args.tor_rotate_minutes > 0 or args.tor_new_identity_every > 0
    )
    current_ip: Optional[str] = None
    last_rotation = started
    try:
        print()
        if rotating:
            current_ip = probe_tor_ip()
            info(
                col(C.CYAN, "[i] Tor exit IP: ")
                + (current_ip or "unknown")
                + col(
                    C.DIM,
                    f" (rotation every {args.tor_rotate_minutes:g} min)"
                    if args.tor_rotate_minutes > 0
                    else f" (rotation every {args.tor_new_identity_every} check(s))",
                )
            )

        for index, username in enumerate(usernames, 1):
            if args.tor and rotation_due(args, index, last_rotation):
                current_ip = rotate_tor_identity(args, checker, current_ip)
                last_rotation = time.time()

            result = checker.check(username)

            if result.error:
                errors += 1
            elif result.code in exists_codes:
                found += 1
                output.add(username)
            elif result.code == 1:
                missing += 1
            else:
                unknown += 1

            print_result(index, total, result, exists_codes, args.only_existing)

            if index < total:
                pause = delay()
                if pause > 0:
                    time.sleep(pause)

    except KeyboardInterrupt:
        print()
        warn("interrupted, writing results collected so far")
    except NoUsableProxy as exc:
        print()
        die(str(exc))
    finally:
        checker.close()
        output.close()

    elapsed = time.time() - started
    print()
    print(col(C.BOLD, f"Checked {total} username(s) in {fmt_duration(elapsed)}"))
    print(f"  exists     {found}")
    print(f"  not found  {missing}")
    print(f"  unknown    {unknown}")
    print(f"  errors     {errors}")
    if output.added:
        print(
            col(
                C.GREEN,
                f"[+] {output.added} existing user(s) appended to {output.path}",
            )
            + col(C.DIM, f" ({output.already_present} already in the file)")
        )
    else:
        print(col(C.DIM, f"[i] no new existing users; file unchanged: {output.path}"))

    if total and errors == total:
        return 1
    return 0


def print_result(index: int,total: int,result: Result,exists_codes: set[int],only_existing: bool,) -> None:
    prefix = f"[{index:>4}/{total}]"

    if result.error:
        status, colour = "error", C.YELLOW
        suffix = f"  {col(C.DIM, '(' + result.error + ')')}"
    elif result.code in exists_codes:
        status, colour = "exists", C.GREEN
        suffix = f"  {col(C.DIM, '(' + result.notes + ')')}" if result.notes else ""
    elif result.code == 1:
        if only_existing:
            return
        status, colour = "not found", C.DIM
        suffix = ""
    else:
        status, colour = f"code={result.code}", C.YELLOW
        suffix = ""

    print(f"{prefix} {col(colour, status.ljust(10))} {result.username}{suffix}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        raise SystemExit(0)
