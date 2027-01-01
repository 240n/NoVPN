"""Public GitHub release downloads over the system route, without credentials."""

import http.client
import json
import re
import ssl
import time
from urllib.parse import urlsplit
from urllib.request import getproxies_environment, proxy_bypass_environment

API = "api.github.com"
DOWNLOAD = "github.com"
ASSET_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com",
               "github-releases.githubusercontent.com"}
MAX_METADATA = 1024 * 1024
RATE_LIMIT = "GitHub временно ограничил запросы. Повторите позже или откройте релизы в браузере."
retry_at = 0.0


def _body(response, limit, deadline):
    # Do not rely on Content-Length. Chunked transfers have the same limit.
    length = response.getheader("Content-Length")
    if length is not None and (not re.fullmatch(r"[0-9]{1,12}", length) or int(length) > limit):
        raise ValueError("Неверный размер ответа GitHub.")
    if response.getheader("Content-Encoding", "identity").lower() != "identity":
        raise ValueError("Неожиданный формат ответа GitHub.")
    data = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        block = response.read1(min(65536, limit + 1 - len(data)))
        if not block:
            break
        data.extend(block)
        if len(data) > limit:
            raise ValueError("Ответ GitHub превышает допустимый размер.")
    if length is not None and len(data) != int(length):
        raise ValueError("GitHub передал неполный файл. Повторите проверку.")
    return bytes(data)


def _asset_location(url):
    # Only GitHub's HTTPS object storage may receive a short-lived signed URL.
    invalid = "Небезопасное перенаправление при загрузке с GitHub."
    if not url or not url.isascii() or re.search(r"[\x00-\x20\x7f\\]", url):
        raise ValueError(invalid)
    try:
        dest = urlsplit(url)
    except ValueError:
        raise ValueError(invalid) from None
    if dest.scheme != "https" or dest.netloc not in ASSET_HOSTS or dest.fragment or not dest.path.startswith("/"):
        raise ValueError(invalid)
    return dest.netloc, dest.path + ("?" + dest.query if dest.query else "")


def _failed(response, api):
    global retry_at
    status = response.status
    if status == 429 or (status == 403 and (response.getheader("X-RateLimit-Remaining") == "0"
                                            or response.getheader("Retry-After") is not None)):
        if api:
            retry = response.getheader("Retry-After", "")
            reset = response.getheader("X-RateLimit-Reset", "")
            delay = int(retry) if re.fullmatch(r"[0-9]{1,9}", retry) else 60
            if response.getheader("X-RateLimit-Remaining") == "0" and re.fullmatch(r"[0-9]{1,12}", reset):
                delay = max(delay, int(reset) - time.time())
            retry_at = time.monotonic() + min(max(delay, 1), 3600)
        raise ValueError(RATE_LIMIT)
    if status in (401, 403, 404):
        raise ValueError("Публичный выпуск или файл NoVPN недоступен. Откройте релизы в браузере.")
    raise ValueError("GitHub не отдал данные выпуска. Повторите проверку позже.")


def _connection(host, context, timeout):
    # Never silently send requests outside an explicitly configured proxy.
    proxies = getproxies_environment()
    proxy = proxies.get("https") or proxies.get("all")
    if not proxy or proxy_bypass_environment(host, proxies):
        return http.client.HTTPSConnection(host, timeout=timeout, context=context)
    try:
        target = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if (target.scheme != "http" or not target.hostname or target.username is not None
                or target.path not in ("", "/") or target.query or target.fragment or target.port == 0):
            raise ValueError
        conn = http.client.HTTPSConnection(target.hostname, target.port or 80, timeout=timeout, context=context)
        conn.set_tunnel(host, port=443)
        return conn
    except ValueError:
        raise ValueError("Не удалось использовать заданный прокси. Откройте релизы в браузере.") from None


def _get(path, *, api, limit):
    if api and time.monotonic() < retry_at:
        raise ValueError(RATE_LIMIT)
    host = API if api else DOWNLOAD
    deadline = time.monotonic() + (20 if api else 120)
    headers = {"User-Agent": "NoVPN-Desktop", "Accept-Encoding": "identity",
               "Accept": "application/vnd.github+json" if api else "application/octet-stream"}
    try:
        # HTTPSConnection never consults gh, .netrc, browser cookies or token variables.
        context = ssl.create_default_context()
        for _ in range(4):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            conn = _connection(host, context, min(12, remaining))
            try:
                conn.request("GET", path, headers=headers)
                with conn.getresponse() as response:
                    if response.status == 200:
                        return _body(response, limit, deadline)
                    if not api and response.status in (301, 302, 303, 307, 308):
                        host, path = _asset_location(response.getheader("Location"))
                        continue
                    _failed(response, api)
            finally:
                conn.close()
        raise ValueError("Слишком много перенаправлений при загрузке с GitHub.")
    except ssl.SSLError:
        raise ValueError("Не удалось подтвердить защищённое соединение с GitHub. Проверьте дату и сертификаты.") from None
    except TimeoutError:
        raise ValueError("GitHub не ответил вовремя. Повторите проверку.") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("Нет ответа GitHub. Проверьте подключение к интернету.") from None


def metadata(path):
    raw = _get(path, api=True, limit=MAX_METADATA)
    try:
        result = json.loads(raw.decode("utf-8"))
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (ValueError, RecursionError):
        raise ValueError("Не удалось прочитать сведения о выпуске GitHub.") from None


def download(path, size):
    return _get(path, api=False, limit=size)
