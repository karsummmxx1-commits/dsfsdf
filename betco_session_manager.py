# -*- coding: utf-8 -*-
"""
BETCO SESSION MANAGER - Tarayıcısız, saf requests ile çalışır.
Chrome yok, Playwright yok. Sadece Python requests.

Önemli env mantığı:
- BC_LOGIN_URL  = accounts-bc signin linki (tam link)
- BC_BASE_URL   = API hostu (ör: https://backofficewebadmin.betconstruct.com)
- BC_PANEL_URL  = panel ekranı / referer (ör: https://backoffice.betconstruct.com/#/customers)
"""

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import requests
import urllib3
from cryptography.fernet import Fernet
from dotenv import load_dotenv

SCRIPT_VERSION = "session-manager-v3-clean-host-separation"
ENV_PATH = Path(__file__).with_name(".env")
STATE_PATH = Path(__file__).with_name("betco_api_state.json.enc")
HEARTBEAT_PATH = Path(__file__).with_name("api_keeper_heartbeat.txt")

SESSION_PING_INTERVAL = 20 * 60
SESSION_MAX_AGE = 25 * 60
LOGIN_RETRY_WAIT = 30
MAX_LOGIN_RETRIES = 5
REQUEST_TIMEOUT = 30

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

DEFAULT_LOGIN_ENDPOINT = "https://api.accounts-bc.com/v1/auth/login"
DEFAULT_TOTP_ENDPOINT = "https://api.accounts-bc.com/v1/twoFaAuth/verifications/codes"
DEFAULT_ACCOUNTS_ORIGIN = "https://www.accounts-bc.com"
DEFAULT_API_BASE = "https://backofficewebadmin.betconstruct.com"
DEFAULT_PANEL_URL = "https://backoffice.betconstruct.com/#/customers"


def _mask_url(text: str) -> str:
    def _replacer(m: re.Match[str]) -> str:
        try:
            parsed = urlparse(m.group(0))
            return f"https://***{parsed.path or '/'}"
        except Exception:
            return "https://***"
    return re.sub(r'https?://[^\s\'\"<>]+', _replacer, str(text))


def log(message: str) -> None:
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {_mask_url(message)}", flush=True)


# ===================== URL YARDIMCILARI =====================
def _normalize_origin(url: str, fallback: str) -> str:
    try:
        parsed = urlparse((url or "").strip())
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        pass
    return fallback


def _ensure_url(value: str, fallback: str) -> str:
    text = (value or "").strip()
    if not text:
        return fallback
    parsed = urlparse(text)
    if parsed.scheme and parsed.netloc:
        return text
    return fallback


# ===================== TOTP =====================
def _hotp(secret: str, counter: int, digits: int = 6) -> str:
    normalized = secret.strip().replace(" ", "").upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def generate_totp(secret: str, period: int = 30, digits: int = 6) -> str:
    return _hotp(secret, int(time.time() // period), digits=digits)


# ===================== ŞİFRELEME =====================
def _write_env_key(new_key: str) -> None:
    try:
        if ENV_PATH.exists():
            content = ENV_PATH.read_text(encoding="utf-8")
        else:
            content = ""

        if re.search(r"^STATE_ENCRYPTION_KEY=.*$", content, flags=re.MULTILINE):
            content = re.sub(
                r"^STATE_ENCRYPTION_KEY=.*$",
                f"STATE_ENCRYPTION_KEY={new_key}",
                content,
                flags=re.MULTILINE,
            )
        else:
            if content and not content.endswith("\n"):
                content += "\n"
            content += "\n# Otomatik - state sifreleme anahtari\n"
            content += f"STATE_ENCRYPTION_KEY={new_key}\n"
        ENV_PATH.write_text(content, encoding="utf-8")
    except Exception as exc:
        log(f"STATE_ENCRYPTION_KEY .env'ye yazılamadı: {exc}")


_fernet_cache: Optional[Fernet] = None


def _get_fernet() -> Fernet:
    global _fernet_cache
    if _fernet_cache is not None:
        return _fernet_cache

    key = os.getenv("STATE_ENCRYPTION_KEY", "").strip()
    if key:
        try:
            _fernet_cache = Fernet(key.encode())
            return _fernet_cache
        except Exception:
            log("Geçersiz STATE_ENCRYPTION_KEY bulundu, yeni anahtar üretilecek.")

    key = Fernet.generate_key().decode()
    os.environ["STATE_ENCRYPTION_KEY"] = key
    _write_env_key(key)
    _fernet_cache = Fernet(key.encode())
    log("Yeni STATE_ENCRYPTION_KEY oluşturuldu.")
    return _fernet_cache


def _encrypt(data: dict) -> bytes:
    return _get_fernet().encrypt(json.dumps(data, ensure_ascii=False).encode("utf-8"))


# ===================== RESPONSE PARSER =====================
def normalize_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    for old, new in {
        "ı": "i", "İ": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
    }.items():
        text = text.replace(old, new)
    return text


def normalize_login(value: Any) -> str:
    return "".join(ch for ch in normalize_text(value) if ch.isalnum())


def find_first_list_of_dicts(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        dict_items = [item for item in value if isinstance(item, dict)]
        if dict_items:
            return dict_items
        for item in value:
            nested = find_first_list_of_dicts(item)
            if nested:
                return nested
    if isinstance(value, dict):
        for key in (
            "ClientRequests", "Objects", "Items", "Rows", "Entities", "Records",
            "Withdrawals", "Payments", "Data", "Clients",
        ):
            nested = find_first_list_of_dicts(value.get(key))
            if nested:
                return nested
        for nested_value in value.values():
            nested = find_first_list_of_dicts(nested_value)
            if nested:
                return nested
    return []


def extract_list(response: Any) -> List[Dict[str, Any]]:
    if isinstance(response, list):
        return [x for x in response if isinstance(x, dict)]
    if isinstance(response, dict):
        data = response.get("Data", response.get("data", response))
        return find_first_list_of_dicts(data)
    return []


class BetcoSession:
    def __init__(self) -> None:
        self.username = os.getenv("BC_USERNAME", "").strip()
        self.password = os.getenv("BC_PASSWORD", "").strip()
        self.totp_secret = os.getenv("BC_TOTP_SECRET", "").strip()

        self.login_url = os.getenv("BC_LOGIN_URL", "").strip()
        self.login_url = _ensure_url(self.login_url, "")
        self.login_endpoint = os.getenv("BC_AUTH_LOGIN_ENDPOINT", DEFAULT_LOGIN_ENDPOINT).strip() or DEFAULT_LOGIN_ENDPOINT
        self.totp_endpoint = os.getenv("BC_AUTH_TOTP_ENDPOINT", DEFAULT_TOTP_ENDPOINT).strip() or DEFAULT_TOTP_ENDPOINT

        self.api_base_url = _normalize_origin(os.getenv("BC_BASE_URL", "").strip(), DEFAULT_API_BASE)

        self.panel_url = _ensure_url(os.getenv("BC_PANEL_URL", "").strip(), DEFAULT_PANEL_URL)
        self.panel_origin = _normalize_origin(self.panel_url, "https://backoffice.betconstruct.com")

        if self.login_url:
            self.accounts_origin = _normalize_origin(self.login_url, DEFAULT_ACCOUNTS_ORIGIN)
            self.accounts_referer = self.login_url
            self.accounts_domain = urlparse(self.login_url).netloc or "www.accounts-bc.com"
        else:
            self.accounts_origin = DEFAULT_ACCOUNTS_ORIGIN
            self.accounts_referer = f"{self.accounts_origin}/"
            self.accounts_domain = "www.accounts-bc.com"

        self.withdrawal_path = os.getenv(
            "BC_WITHDRAWAL_PATH",
            "/api/tr/Client/GetClientWithdrawalRequestsWithTotals",
        )
        self.clients_path = os.getenv(
            "BC_CLIENTS_PATH",
            "/api/tr/Client/GetClients",
        )

        self._session = requests.Session()
        self._auth_token: Optional[str] = None
        self._session_cookies: Dict[str, str] = {}
        self._last_login_at: Optional[datetime] = None
        self._last_ping_at: Optional[datetime] = None
        self._login_lock = threading.Lock()
        self._verify_ssl = not (
            os.getenv("BC_IGNORE_HTTPS", "false").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._setup_session()

    def _setup_session(self) -> None:
        self._session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": self.accounts_origin,
            "Referer": self.accounts_referer,
            "X-Requested-With": "XMLHttpRequest",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
            "sec-ch-ua": '"Google Chrome";v="120", "Not.A/Brand";v="8", "Chromium";v="120"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
        })
        if not self._verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _build_return_url(self) -> str:
        explicit = os.getenv("BC_RETURN_URL", "").strip()
        if explicit:
            return explicit

        if self.login_url:
            try:
                parsed = urlparse(self.login_url)
                query = parse_qs(parsed.query)
                raw = query.get("returnUrl", [""])[0]
                if raw:
                    return unquote(raw)
            except Exception:
                pass

        redirect_uri = f"{self.api_base_url}/api/en/account/ssocallback"
        return (
            "https://api.accounts-bc.com/connect/authorize"
            "?client_id=BackOfficeSSO"
            "&response_type=code%20token%20id_token"
            "&scope=openid%20profile%20email%20offline_access%20introspect.full.access%20real_ip"
            f"&redirect_uri={requests.utils.quote(redirect_uri, safe='')}"
            f"&state={requests.utils.quote(self.panel_origin + '/', safe='')}"
            f"&nonce={requests.utils.quote(self.api_base_url, safe='')}"
            "&response_mode=form_post"
        )

    def _extract_auth_token(self) -> None:
        self._session_cookies = {cookie.name: cookie.value for cookie in self._session.cookies}
        auth_cookie = (
            self._session_cookies.get("authentication")
            or self._session_cookies.get("auth_token")
            or self._session_cookies.get(".AspNetCore.Identity.Application")
            or ""
        )
        if auth_cookie:
            self._auth_token = auth_cookie
            log("Auth token cookie'den alındı.")
        else:
            self._auth_token = None
            log("Auth token cookie bulunamadı, sadece cookie ile devam edilecek.")

    def _do_sso_callback(self) -> None:
        callback_paths = [
            os.getenv("BC_SSO_CALLBACK_PATH", "").strip(),
            "/api/en/account/ssocallback",
            "/api/tr/account/ssocallback",
            "/api/account/ssocallback",
        ]
        for path in callback_paths:
            if not path:
                continue
            url = path if path.startswith("http") else f"{self.api_base_url.rstrip('/')}{path}"
            try:
                resp = self._session.get(
                    url,
                    timeout=REQUEST_TIMEOUT,
                    verify=self._verify_ssl,
                    allow_redirects=True,
                )
                log(f"SSO callback denendi: {path} -> {resp.status_code}")
                if resp.status_code < 400:
                    break
            except Exception as exc:
                log(f"SSO callback hatası: {exc}")

        self._session.headers.update({
            "Origin": self.panel_origin,
            "Referer": self.panel_url,
            "sec-fetch-site": "same-site",
        })

    def _prime_login_session(self) -> None:
        if not self.login_url:
            return
        try:
            resp = self._session.get(
                self.login_url,
                timeout=REQUEST_TIMEOUT,
                verify=self._verify_ssl,
                allow_redirects=True,
            )
            log(f"Signin sayfası açıldı: {resp.status_code}")
        except Exception as exc:
            log(f"Signin sayfası açılamadı: {exc}")

    def _do_login(self) -> bool:
        if not self.username or not self.password:
            log("HATA: BC_USERNAME veya BC_PASSWORD eksik!")
            return False

        log("Login başlatılıyor...")
        self._session.cookies.clear()
        self._auth_token = None
        self._session_cookies = {}

        try:
            self._prime_login_session()
            login_payload = {
                "email": self.username,
                "password": self.password,
                "domain": self.accounts_domain,
                "returnUrl": self._build_return_url(),
            }
            resp = self._session.post(
                self.login_endpoint,
                json=login_payload,
                timeout=REQUEST_TIMEOUT,
                verify=self._verify_ssl,
            )
            if resp.status_code != 200:
                log(f"Login HTTP hatası: {resp.status_code} {resp.text[:200]}")
                return False

            data = resp.json()
            log(f"Login yanıtı: requestTwoFactor={data.get('requestTwoFactor')}")
            if data.get("requestTwoFactor"):
                if not self.totp_secret:
                    log("HATA: BC_TOTP_SECRET eksik ama 2FA gerekiyor!")
                    return False
                totp_code = generate_totp(self.totp_secret)
                log(f"TOTP kodu üretildi (son 2 hane): **{totp_code[-2:]}")
                totp_payload = {"twoFactorCode": totp_code, "rememberMachine": False}
                resp2 = self._session.post(
                    self.totp_endpoint,
                    json=totp_payload,
                    headers={
                        "Origin": self.accounts_origin,
                        "Referer": self.accounts_referer,
                        "sec-fetch-site": "same-site",
                        "User-Agent": USER_AGENT,
                    },
                    timeout=REQUEST_TIMEOUT,
                    verify=self._verify_ssl,
                )
                if resp2.status_code not in (200, 201, 204, 302):
                    log(f"2FA HTTP hatası: {resp2.status_code} - {resp2.text[:200]}")
                    return False
                log("2FA doğrulandı.")

            self._do_sso_callback()
            self._extract_auth_token()
            self._last_login_at = datetime.now()
            self._last_ping_at = datetime.now()
            self._save_state()
            log("✅ Login başarılı! Session aktif.")
            return True
        except Exception as exc:
            log(f"Login isteği hatası: {exc}")
            return False

    def _get_api_headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
            "Content-Type": "application/json;charset=UTF-8",
            "Origin": self.panel_origin,
            "Referer": self.panel_url,
            "User-Agent": USER_AGENT,
            "X-Requested-With": "XMLHttpRequest",
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
        }
        if self._auth_token:
            headers["authentication"] = self._auth_token
        return headers

    def _extract_json(self, resp: requests.Response) -> Any:
        content_type = resp.headers.get("Content-Type", "")
        if "json" not in content_type.lower():
            preview = (resp.text or "")[:250].lower()
            if any(x in preview for x in ("login", "password", "sign in", "authentication")):
                raise RuntimeError("session_expired")
        return resp.json()

    def _post_api(self, url: str, payload: Dict[str, Any]) -> requests.Response:
        return self._session.post(
            url,
            json=payload,
            headers=self._get_api_headers(),
            timeout=REQUEST_TIMEOUT,
            verify=self._verify_ssl,
        )

    def _ping_session(self) -> bool:
        try:
            url = self.api_base_url + self.clients_path
            payload = {
                "Id": "",
                "FirstName": "",
                "LastName": "",
                "Login": "",
                "ClientLogin": "",
                "UserName": "",
                "SkeepRows": 0,
                "SkipRows": 0,
                "MaxRows": 1,
                "IsOrderedDesc": True,
                "OrderedItem": 1,
                "IsStartWithSearch": False,
            }
            resp = self._post_api(url, payload)
            self._last_ping_at = datetime.now()
            if resp.status_code in (401, 403):
                log("Session ping: Yetkisiz → re-login gerekli.")
                return False
            log(f"✅ Session ping başarılı. ({resp.status_code})")
            return resp.status_code == 200
        except Exception as exc:
            log(f"Session ping hatası: {exc}")
            return False

    def _is_session_valid(self) -> bool:
        if not self._last_login_at:
            return False
        age = (datetime.now() - self._last_login_at).total_seconds()
        return age < SESSION_MAX_AGE

    def ensure_logged_in(self) -> bool:
        if self._is_session_valid():
            return True

        with self._login_lock:
            if self._is_session_valid():
                return True
            for attempt in range(1, MAX_LOGIN_RETRIES + 1):
                log(f"Login denemesi {attempt}/{MAX_LOGIN_RETRIES}...")
                if self._do_login():
                    return True
                if attempt < MAX_LOGIN_RETRIES:
                    wait = LOGIN_RETRY_WAIT * attempt
                    log(f"{wait} saniye sonra tekrar denenecek...")
                    time.sleep(wait)
            log("❌ Maksimum login denemesi aşıldı!")
            return False

    def _find_client_id(self, username: str) -> Tuple[Optional[str], Optional[str]]:
        url = self.api_base_url + self.clients_path
        payload = {
            "Id": "",
            "FirstName": "",
            "LastName": "",
            "Login": username,
            "ClientLogin": username,
            "UserName": username,
            "SkeepRows": 0,
            "SkipRows": 0,
            "MaxRows": 50,
            "IsOrderedDesc": True,
            "OrderedItem": 1,
            "IsStartWithSearch": False,
        }
        try:
            resp = self._post_api(url, payload)
            if resp.status_code in (401, 403):
                self._last_login_at = None
                return None, "session_expired"
            if resp.status_code != 200:
                log(f"Client arama HTTP hatası: {resp.status_code} {resp.text[:200]}")
                return None, f"http_{resp.status_code}"

            data = self._extract_json(resp)
            if isinstance(data, dict) and data.get("HasError"):
                return None, "client_search_error"

            items = extract_list(data)
            if not items:
                return None, "not_found"

            normalized_username = normalize_login(username)
            for item in items:
                login = normalize_login(item.get("Login") or item.get("ClientLogin") or item.get("UserName") or "")
                if login == normalized_username:
                    client_id = item.get("Id") or item.get("ClientId")
                    if client_id:
                        return str(client_id), None

            first = items[0]
            client_id = first.get("Id") or first.get("ClientId")
            return (str(client_id), None) if client_id else (None, "not_found")
        except requests.exceptions.Timeout:
            return None, "timeout"
        except requests.exceptions.ConnectionError:
            return None, "connection_error"
        except Exception as exc:
            log(f"Client arama hatası: {exc}")
            return None, str(exc)

    def get_withdrawals(self, username: str) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
        if not self.ensure_logged_in():
            return None, "session_error"

        client_id, error = self._find_client_id(username)
        if error == "session_expired":
            self._last_login_at = None
            if not self.ensure_logged_in():
                return None, "session_error"
            client_id, error = self._find_client_id(username)

        if error:
            return None, error
        if not client_id:
            return None, "not_found"

        url = self.api_base_url + self.withdrawal_path
        payload = {
            "ClientId": client_id,
            "Id": client_id,
            "Login": username,
            "ClientLogin": username,
            "UserName": username,
            "SkipRows": 0,
            "SkeepRows": 0,
            "MaxRows": 100,
            "IsOrderedDesc": True,
        }
        try:
            resp = self._post_api(url, payload)
            if resp.status_code in (401, 403):
                log("Çekim sorgusu: Yetkisiz → session expire, re-login...")
                self._last_login_at = None
                if not self.ensure_logged_in():
                    return None, "session_error"
                resp = self._post_api(url, payload)

            if resp.status_code != 200:
                log(f"Çekim API hatası: {resp.status_code} {resp.text[:200]}")
                return None, f"http_{resp.status_code}"

            data = self._extract_json(resp)
            if isinstance(data, dict) and data.get("HasError"):
                return None, "withdrawal_api_error"

            items = extract_list(data)
            if not items:
                return [], None

            normalized_username = normalize_login(username)
            matching: List[Dict[str, Any]] = []
            for item in items:
                item_login = normalize_login(item.get("Login") or item.get("ClientLogin") or item.get("UserName") or "")
                if item_login == normalized_username or str(item.get("ClientId") or "") == str(client_id):
                    matching.append(item)
            return matching or items, None
        except requests.exceptions.Timeout:
            return None, "timeout"
        except requests.exceptions.ConnectionError:
            return None, "connection_error"
        except Exception as exc:
            log(f"Çekim sorgusu hatası: {exc}")
            return None, str(exc)

    def _save_state(self) -> None:
        try:
            state = {
                "api_base": self.api_base_url,
                "auth_token": self._auth_token or "",
                "session_cookies": self._session_cookies,
                "last_login_at": self._last_login_at.isoformat() if self._last_login_at else "",
                "status": "active",
                "keeper_version": SCRIPT_VERSION,
                "heartbeat": time.time(),
                "captured_clients_request": {
                    "url": self.api_base_url + self.clients_path,
                    "method": "POST",
                    "headers": self._get_api_headers(),
                },
                "captured_withdrawal_request": {
                    "url": self.api_base_url + self.withdrawal_path,
                    "method": "POST",
                    "headers": self._get_api_headers(),
                },
            }
            encrypted = _encrypt(state)
            with tempfile.NamedTemporaryFile("wb", delete=False, dir=str(STATE_PATH.parent), suffix=".tmp") as tmp:
                tmp.write(encrypted)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = Path(tmp.name)
            os.replace(tmp_path, STATE_PATH)
            HEARTBEAT_PATH.write_text(str(time.time()), encoding="utf-8")
            log("State kaydedildi.")
        except Exception as exc:
            log(f"State kaydetme hatası: {exc}")

    def run_keepalive_loop(self) -> None:
        log("Keep-alive döngüsü başlatıldı.")
        while True:
            try:
                time.sleep(60)
                if self._last_ping_at:
                    elapsed = (datetime.now() - self._last_ping_at).total_seconds()
                    if elapsed >= SESSION_PING_INTERVAL:
                        log("Session ping zamanı geldi...")
                        if not self._ping_session():
                            log("Ping başarısız → re-login...")
                            self._last_login_at = None
                            self.ensure_logged_in()
                else:
                    self._ping_session()
                HEARTBEAT_PATH.write_text(str(time.time()), encoding="utf-8")
            except Exception as exc:
                log(f"Keep-alive hatası: {exc}")
                time.sleep(30)


_session_instance: Optional[BetcoSession] = None


def get_session() -> BetcoSession:
    global _session_instance
    if _session_instance is None:
        load_dotenv(ENV_PATH)
        _session_instance = BetcoSession()
    return _session_instance
