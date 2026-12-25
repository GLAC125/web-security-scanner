#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Пассивный анализатор базовой безопасности веб-сайтов.

Программа делает только обычные GET-запросы и TLS-рукопожатия:
  * сама страница (с переходом по перенаправлениям);
  * проверка перенаправления с http:// на https://;
  * /robots.txt и /.well-known/security.txt (или /security.txt).
Никакого перебора каталогов, фаззинга и вредоносных данных.

Установка:  pip install PyQt6 "httpx[socks]" "cryptography>=42" certifi
Запуск:     python site_security_checker.py
"""

from __future__ import annotations

import html
import ipaddress
import re
import socket
import ssl
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

import certifi
import httpx
import idna
from cryptography import x509
from cryptography.x509.oid import NameOID
from PyQt6.QtCore import QObject, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QProgressBar, QPushButton, QTextBrowser,
    QVBoxLayout, QWidget,
)

TIMEOUT = 10.0               # секунд на одну сетевую операцию
MAX_BODY = 256 * 1024        # больше этого объёма страницу не читаем
USER_AGENT = "Mozilla/5.0 (compatible; SiteSecurityChecker/1.0; passive-check)"


# ─────────────────────────────  Модель отчёта  ──────────────────────────────

class Level(IntEnum):
    CRITICAL = 0
    WARNING = 1
    INFO = 2
    OK = 3


LEVEL_STYLE = {
    Level.CRITICAL: ("КРИТИЧНО", "#ff5c6c"),
    Level.WARNING: ("ПРЕДУПРЕЖДЕНИЕ", "#ffb547"),
    Level.INFO: ("ИНФОРМАЦИЯ", "#5aa9ff"),
    Level.OK: ("НОРМА", "#45cf85"),
}

SEC_TLS = "HTTPS и SSL/TLS-сертификат"
SEC_HEADERS = "Защитные HTTP-заголовки"
SEC_LEAKS = "Раскрытие информации о ПО"
SEC_COOKIES = "Cookies"
SEC_FILES = "Информационные файлы"
SEC_GENERAL = "Общие сведения"
SECTION_ORDER = [SEC_GENERAL, SEC_TLS, SEC_HEADERS, SEC_LEAKS, SEC_COOKIES, SEC_FILES]


@dataclass
class Finding:
    section: str
    level: Level
    title: str
    details: str = ""
    why: str = ""
    fix: str = ""
    code: str = ""


@dataclass
class Report:
    url: str
    final_url: str = ""
    status: int = 0
    created: datetime = field(default_factory=datetime.now)
    findings: list[Finding] = field(default_factory=list)

    def add(self, section: str, level: Level, title: str, details: str = "",
            why: str = "", fix: str = "", code: str = "") -> None:
        self.findings.append(Finding(section, level, title, details, why, fix, code))

    def count(self, level: Level) -> int:
        return sum(1 for f in self.findings if f.level == level)


class ScanError(Exception):
    """Ошибка с понятным пользователю сообщением."""


# ──────────────────────────────  Разбор адреса  ─────────────────────────────

HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def normalize_url(raw: str) -> str:
    """Проверяет введённый адрес и приводит его к виду scheme://host[:port]/path."""
    text = raw.strip()
    if not text:
        raise ScanError("Введите адрес сайта, например example.com")
    if any(c.isspace() for c in text) or "\\" in text:
        raise ScanError("В адресе не должно быть пробелов и обратных слешей.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise ScanError("Неверный формат адреса (проверьте номер порта).") from None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ScanError("Поддерживаются только адреса http:// и https://")
    if parts.username is not None or parts.password is not None:
        raise ScanError("Уберите из адреса логин и пароль.")
    if port == 0:
        raise ScanError("Неверный номер порта.")

    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ScanError("Не указано имя сайта.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is None:
        if not host.isascii():   # кириллические и другие национальные домены
            try:
                host = idna.encode(host, uts46=True).decode("ascii")
            except idna.IDNAError:
                raise ScanError("Некорректное доменное имя.") from None
        labels = host.split(".")
        valid = (len(labels) >= 2 and all(HOST_LABEL.match(x) for x in labels)
                 and not labels[-1].isdigit())
        if host != "localhost" and not valid:
            raise ScanError("Неверный формат адреса. Пример: https://example.com")

    netloc = f"[{host}]" if ip is not None and ip.version == 6 else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


# ─────────────────────────────  Сетевые функции  ────────────────────────────

def build_ssl_context() -> ssl.SSLContext:
    """Доверяем системному хранилищу сертификатов и набору certifi."""
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=certifi.where())
    return context


def make_client(verify) -> httpx.Client:
    return httpx.Client(
        verify=verify, timeout=TIMEOUT, follow_redirects=True, max_redirects=8,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"},
    )


@dataclass
class Page:
    url: str
    status: int
    headers: httpx.Headers
    cookies: list[str]
    body: str


def fetch(client: httpx.Client, url: str) -> Page:
    """Один обычный GET. Тело читается не более MAX_BODY байт."""
    with client.stream("GET", url) as response:
        chunks, size = [], 0
        deadline = time.monotonic() + TIMEOUT
        for chunk in response.iter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BODY or time.monotonic() > deadline:
                break
        body = b"".join(chunks)[:MAX_BODY].decode("utf-8", errors="replace")
        cookies: list[str] = []
        for item in [*response.history, response]:
            cookies += item.headers.get_list("set-cookie")
        return Page(str(response.url), response.status_code,
                    response.headers, cookies, body)


def internet_available() -> bool:
    """Вызывается только после ошибки: пробуем открыть соединение без DNS."""
    for address in (("77.88.8.8", 53), ("8.8.8.8", 53), ("1.1.1.1", 443)):
        try:
            with socket.create_connection(address, timeout=2):
                return True
        except OSError:
            continue
    return False


def is_local_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def explain_error(exc: Exception, url: str) -> str:
    host = urlsplit(url).hostname or url
    if isinstance(exc, httpx.TooManyRedirects):
        return "Слишком много перенаправлений: возможно, на сайте настроен бесконечный редирект."
    if isinstance(exc, httpx.ProxyError):
        return f"Ошибка прокси-сервера. Проверьте настройки прокси/VPN.\n{exc}"
    if not is_local_host(host):
        try:
            socket.getaddrinfo(host, None)
            resolved = True
        except OSError:
            resolved = False
        if not internet_available():
            return ("Похоже, нет подключения к интернету (или сеть, прокси, VPN "
                    "блокируют соединения).")
        if not resolved:
            return f"Домен {host} не найден. Проверьте написание адреса."
    if isinstance(exc, httpx.TimeoutException):
        return f"Сервер {host} не ответил за {TIMEOUT:.0f} секунд."
    if "refused" in str(exc).lower() or "10061" in str(exc):
        return f"Сервер {host} отклонил соединение: порт закрыт или сайт не работает."
    if "SSL" in str(exc) or "TLS" in str(exc):
        return (f"Не удалось установить защищённое соединение с {host}. Возможно, "
                f"сервер использует устаревшую или неверную настройку TLS.\n{exc}")
    return f"Не удалось подключиться к {host}: {exc}"


# ───────────────────────────────  HTTPS и TLS  ──────────────────────────────

VERIFY_ERRORS = {
    9: "срок действия сертификата ещё не начался",
    10: "срок действия сертификата истёк",
    18: "самоподписанный сертификат",
    19: "в цепочке есть самоподписанный (недоверенный) сертификат",
    20: "неизвестный удостоверяющий центр или неполная цепочка сертификатов",
    21: "не удаётся проверить цепочку сертификатов",
    62: "сертификат выдан для другого домена",
    64: "сертификат не соответствует IP-адресу",
}


@dataclass
class TlsInfo:
    host: str
    verified: bool = False
    error: str = ""
    protocol: str = ""
    issuer: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None


def _handshake(host: str, port: int, context: ssl.SSLContext) -> tuple[str, bytes]:
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version() or "", tls.getpeercert(binary_form=True) or b""


def probe_tls(host: str, port: int) -> TlsInfo:
    info = TlsInfo(host)
    try:
        info.protocol, der = _handshake(host, port, build_ssl_context())
        info.verified = True
    except ssl.SSLCertVerificationError as exc:
        info.error = VERIFY_ERRORS.get(exc.verify_code, exc.verify_message)
        # Повторяем без проверки только чтобы прочитать данные сертификата.
        unchecked = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        info.protocol, der = _handshake(host, port, unchecked)

    try:
        cert = x509.load_der_x509_certificate(der)
        info.not_before = cert.not_valid_before_utc
        info.not_after = cert.not_valid_after_utc
        names = (cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                 + cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME))
        info.issuer = ", ".join(str(n.value) for n in names)
    except ValueError:
        pass   # нестандартный сертификат: статус доверия всё равно известен
    return info


def analyze_tls(report: Report, info: TlsInfo) -> None:
    renew = f"sudo certbot --nginx -d {info.host}\nsudo certbot renew --dry-run"
    facts = []
    if info.not_after:
        facts.append(f"Действует до: {info.not_after:%d.%m.%Y %H:%M} UTC")
    if info.issuer:
        facts.append(f"Кем выдан: {info.issuer}")
    facts_text = "\n".join(facts)

    if not info.verified:
        report.add(SEC_TLS, Level.CRITICAL, f"Недоверенный сертификат ({info.host})",
                   f"Причина: {info.error}.\n{facts_text}",
                   "Браузер покажет посетителям предупреждение, а подлинность сервера "
                   "не подтверждена: трафик могут перехватить.",
                   "Установите сертификат доверенного центра (например, бесплатный "
                   "Let's Encrypt) с полной цепочкой и правильным доменным именем.", renew)
    elif info.not_after and info.not_before:
        left = (info.not_after - datetime.now(timezone.utc)).total_seconds() / 86400
        lifetime = (info.not_after - info.not_before).total_seconds() / 86400
        # Пороги зависят от срока жизни: короткие сертификаты обновляются чаще.
        if left <= min(7, lifetime / 8):
            level, title = Level.CRITICAL, "Сертификат вот-вот истечёт"
        elif left <= min(21, lifetime / 4):
            level, title = Level.WARNING, "Сертификат скоро истечёт"
        else:
            level, title = Level.OK, "Сертификат действителен"
        report.add(SEC_TLS, level, f"{title} ({info.host})",
                   f"Осталось дней: {max(int(left), 0)}.\n{facts_text}",
                   "" if level == Level.OK else
                   "После окончания срока браузеры перестанут открывать сайт без предупреждения.",
                   "" if level == Level.OK else
                   "Обновите сертификат и проверьте, что автоматическое продление работает.",
                   "" if level == Level.OK else renew)
    else:
        report.add(SEC_TLS, Level.OK, f"Сертификату можно доверять ({info.host})")

    if info.protocol in ("SSLv3", "TLSv1", "TLSv1.1"):
        report.add(SEC_TLS, Level.WARNING, f"Устаревший протокол {info.protocol}",
                   why="Старые версии TLS имеют известные слабости и отключены в браузерах.",
                   fix="Оставьте только TLS 1.2 и 1.3.", code="ssl_protocols TLSv1.2 TLSv1.3;")
    elif info.protocol:
        report.add(SEC_TLS, Level.OK, f"Протокол {info.protocol} ({info.host})")


def run_tls_check(report: Report, host: str, port: int) -> TlsInfo | None:
    try:
        info = probe_tls(host, port)
    except ssl.SSLError as exc:
        report.add(SEC_TLS, Level.CRITICAL, f"Сбой TLS-рукопожатия ({host})", str(exc),
                   "Клиенты могут не суметь установить защищённое соединение.",
                   "Включите TLS 1.2/1.3 и проверьте конфигурацию сертификата.",
                   "ssl_protocols TLSv1.2 TLSv1.3;")
        return None
    except OSError:
        return None   # сетевую ошибку покажет основной запрос
    analyze_tls(report, info)
    return info


def check_http_redirect(client: httpx.Client, report: Report, host: str) -> None:
    """Открывает http://host/ и смотрит, переводит ли сервер на HTTPS."""
    shown = f"[{host}]" if ":" in host else host
    url = f"http://{shown}/"
    fix = "Настройте постоянное перенаправление (301) всех HTTP-запросов на HTTPS."
    code = (f"# nginx\nserver {{\n    listen 80;\n    server_name {host};\n"
            f"    return 301 https://$host$request_uri;\n}}\n\n"
            f"# Apache\nRedirect permanent / https://{host}/")
    why = ("Посетитель, набравший адрес без https://, передаёт данные открытым "
           "текстом, и их можно прочитать или подменить.")
    try:
        for _ in range(5):
            with client.stream("GET", url, follow_redirects=False) as response:
                status = response.status_code
                location = response.headers.get("location")
            if status in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                if url.lower().startswith("https://"):
                    report.add(SEC_TLS, Level.OK, "HTTP перенаправляется на HTTPS", url)
                    return
                continue
            if status < 400:
                report.add(SEC_TLS, Level.CRITICAL, "Сайт доступен по HTTP без шифрования",
                           f"{url} отвечает кодом {status} и не переводит на HTTPS.",
                           why, fix, code)
            else:
                report.add(SEC_TLS, Level.INFO, "Перенаправление на HTTPS не подтверждено",
                           f"{url} вернул код {status}.")
            return
        report.add(SEC_TLS, Level.WARNING, "Длинная цепочка HTTP-перенаправлений",
                   "За 5 шагов переход на HTTPS не произошёл.", why, fix, code)
    except (httpx.ConnectError, httpx.ConnectTimeout):
        report.add(SEC_TLS, Level.OK, "Незашифрованный HTTP (порт 80) недоступен")
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        report.add(SEC_TLS, Level.INFO, "Не удалось проверить перенаправление с HTTP", str(exc))


# ─────────────────────────────  HTTP-заголовки  ─────────────────────────────

class MetaParser(HTMLParser):
    """CSP и Referrer-Policy можно задать и через <meta> на странице."""

    def __init__(self):
        super().__init__()
        self.csp: list[str] = []
        self.referrer = ""

    def handle_starttag(self, tag, attrs):
        if tag != "meta":
            return
        data = {key: value or "" for key, value in attrs}
        if data.get("http-equiv", "").lower() == "content-security-policy":
            self.csp.append(data.get("content", ""))
        if data.get("name", "").lower() == "referrer":
            self.referrer = data.get("content", "")


def header_code(name: str, value: str) -> str:
    return (f'# nginx\nadd_header {name} "{value}" always;\n\n'
            f'# Apache (mod_headers)\nHeader always set {name} "{value}"')


def parse_csp(values: list[str]) -> list[dict[str, list[str]]]:
    policies = []
    for value in values:
        for chunk in value.split(","):
            directives: dict[str, list[str]] = {}
            for part in chunk.split(";"):
                tokens = part.lower().split()
                if tokens:
                    directives.setdefault(tokens[0], tokens[1:])
            if directives:
                policies.append(directives)
    return policies


def script_weaknesses(policy: dict[str, list[str]]) -> set[str] | None:
    """None означает, что политика вообще не ограничивает скрипты."""
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return None
    weak = set()
    has_nonce_or_hash = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    strict_dynamic = "'strict-dynamic'" in sources
    if "'unsafe-inline'" in sources and not (has_nonce_or_hash or strict_dynamic):
        weak.add("'unsafe-inline' (разрешены любые встроенные скрипты)")
    if "'unsafe-eval'" in sources:
        weak.add("'unsafe-eval' (разрешён eval)")
    if not strict_dynamic and {"*", "http:", "https:", "data:"} & set(sources):
        weak.add("слишком широкие источники скриптов (*, http:, https:, data:)")
    return weak


def check_hsts(report: Report, headers: httpx.Headers, is_https: bool) -> None:
    name = "Strict-Transport-Security"
    if not is_https:
        report.add(SEC_HEADERS, Level.INFO, f"{name} не действует без HTTPS",
                   "Браузеры игнорируют этот заголовок в HTTP-ответах. Сначала включите HTTPS.")
        return
    why = ("HSTS заставляет браузер всегда использовать HTTPS и защищает от "
           "подмены соединения на незашифрованное (SSL stripping).")
    fix = ("Добавьте заголовок со сроком не меньше 6 месяцев. includeSubDomains "
           "включайте, только если все поддомены работают по HTTPS.")
    code = header_code(name, "max-age=31536000; includeSubDomains")
    values = headers.get_list(name)
    if not values:
        report.add(SEC_HEADERS, Level.WARNING, f"Нет заголовка {name}",
                   why=why, fix=fix, code=code)
        return
    value = values[0]   # браузер учитывает только первый
    match = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    if not match:
        title = f"{name}: не указан max-age"
    elif int(match[1]) == 0:
        title = f"{name} отключён (max-age=0)"
    elif int(match[1]) < 15_552_000:
        title = f"{name}: слишком маленький max-age"
    else:
        note = "" if "includesubdomains" in value.lower() else \
            "\nПоддомены не защищены (нет includeSubDomains)."
        report.add(SEC_HEADERS, Level.OK, f"{name} настроен", value + note)
        return
    report.add(SEC_HEADERS, Level.WARNING, title, value, why, fix, code)


def check_csp(report: Report, headers: httpx.Headers, meta: MetaParser) -> None:
    name = "Content-Security-Policy"
    values = headers.get_list(name)
    policies = parse_csp(values + meta.csp)
    why = ("CSP ограничивает источники скриптов и других ресурсов и сильно "
           "снижает ущерб от XSS-атак.")
    fix = ("Начните с режима Content-Security-Policy-Report-Only, посмотрите нарушения "
           "в консоли браузера, доработайте политику и включите её.")
    code = header_code(name, "default-src 'self'; object-src 'none'; "
                             "base-uri 'self'; frame-ancestors 'self'")
    if not policies:
        report_only = headers.get("content-security-policy-report-only")
        report.add(SEC_HEADERS, Level.WARNING,
                   f"{name} только в режиме наблюдения" if report_only else f"Нет заголовка {name}",
                   "Report-Only ничего не блокирует." if report_only else "",
                   why, fix, code)
        return

    shown = "\n".join(values) or "Задана через <meta>: " + "; ".join(meta.csp)
    # Действуют все политики сразу: слабость остаётся, только если она есть в каждой.
    results = [w for w in map(script_weaknesses, policies) if w is not None]
    if not results:
        problems = ["скрипты не ограничены (нет script-src и default-src)"]
    else:
        problems = sorted(set.intersection(*results))
    if problems:
        report.add(SEC_HEADERS, Level.WARNING, f"{name} есть, но ослаблена",
                   "Проблемы: " + "; ".join(problems) + f".\n{shown}", why,
                   "Уберите небезопасные источники; встроенные скрипты разрешайте "
                   "через nonce или хеши.", code)
    else:
        report.add(SEC_HEADERS, Level.OK, f"{name} настроена", shown)


def check_framing(report: Report, headers: httpx.Headers) -> None:
    ancestors = [p["frame-ancestors"]
                 for p in parse_csp(headers.get_list("content-security-policy"))
                 if "frame-ancestors" in p]
    xfo = headers.get("x-frame-options", "")
    values = {v.strip().upper() for v in xfo.split(",") if v.strip()}
    why = ("Без защиты страницу можно встроить в чужой сайт через iframe и обманом "
           "заставить пользователя нажимать на скрытые кнопки (clickjacking).")
    fix = "Разрешите встраивание только своему домену или запретите полностью (DENY)."
    code = header_code("X-Frame-Options", "SAMEORIGIN")

    if ancestors:   # frame-ancestors имеет приоритет над X-Frame-Options
        if any(not {"*", "http:", "https:"} & set(a) for a in ancestors):
            report.add(SEC_HEADERS, Level.OK, "Защита от встраивания настроена",
                       "Через CSP frame-ancestors.")
        else:
            report.add(SEC_HEADERS, Level.WARNING, "frame-ancestors разрешает любые сайты",
                       "X-Frame-Options в этом случае браузерами игнорируется.", why,
                       "Замените на frame-ancestors 'self' или 'none'.",
                       header_code("Content-Security-Policy", "frame-ancestors 'self'"))
    elif values in ({"DENY"}, {"SAMEORIGIN"}):
        report.add(SEC_HEADERS, Level.OK, "X-Frame-Options настроен", xfo)
    elif values:
        report.add(SEC_HEADERS, Level.WARNING, "Некорректный X-Frame-Options",
                   f"Значение «{xfo}» не поддерживается или противоречиво.", why, fix, code)
    else:
        report.add(SEC_HEADERS, Level.WARNING, "Нет защиты от встраивания (X-Frame-Options)",
                   why=why, fix=fix, code=code)


def check_nosniff(report: Report, headers: httpx.Headers) -> None:
    name = "X-Content-Type-Options"
    value = headers.get(name, "")
    if value.split(",")[0].strip().lower() == "nosniff":
        report.add(SEC_HEADERS, Level.OK, f"{name}: nosniff")
        return
    report.add(SEC_HEADERS, Level.WARNING,
               f"Некорректный {name}" if value else f"Нет заголовка {name}", value,
               "Браузер может «угадать» тип файла и выполнить загруженный "
               "пользователем файл как скрипт.",
               "Добавьте заголовок со значением nosniff.", header_code(name, "nosniff"))


def check_referrer(report: Report, headers: httpx.Headers, meta: MetaParser) -> None:
    name = "Referrer-Policy"
    known = {"no-referrer", "no-referrer-when-downgrade", "origin",
             "origin-when-cross-origin", "same-origin", "strict-origin",
             "strict-origin-when-cross-origin", "unsafe-url"}
    raw = headers.get(name) or meta.referrer
    # Браузер берёт последнее распознанное значение из списка.
    recognized = [t for t in (x.strip().lower() for x in raw.split(",")) if t in known]
    why = ("Адреса страниц (иногда с токенами и личными данными в параметрах) "
           "могут утекать на сторонние сайты в заголовке Referer.")
    fix = "Задайте явную и строгую политику."
    code = header_code(name, "strict-origin-when-cross-origin")
    if not raw:
        report.add(SEC_HEADERS, Level.WARNING, f"Нет заголовка {name}",
                   "Риск невысокий: современные браузеры по умолчанию ведут себя "
                   "достаточно строго, но старые могут передавать полный адрес.",
                   why, fix, code)
    elif not recognized:
        report.add(SEC_HEADERS, Level.WARNING, f"Некорректный {name}", raw, why, fix, code)
    elif recognized[-1] in ("unsafe-url", "no-referrer-when-downgrade"):
        report.add(SEC_HEADERS, Level.WARNING, f"Слабая {name}", raw, why, fix, code)
    else:
        report.add(SEC_HEADERS, Level.OK, f"{name} настроен", raw)


def check_disclosure(report: Report, headers: httpx.Headers) -> None:
    why = ("Зная программу и её версию, злоумышленнику проще подобрать "
           "известные уязвимости.")
    server = headers.get("server", "")
    if not server:
        report.add(SEC_LEAKS, Level.OK, "Заголовок Server отсутствует")
    elif re.search(r"\d+\.\d+|/\s*\d", server):
        report.add(SEC_LEAKS, Level.WARNING, "Server раскрывает версию ПО", f"Server: {server}",
                   why, "Отключите вывод версии и регулярно обновляйте сервер.",
                   "# nginx\nserver_tokens off;\n\n# Apache\nServerTokens Prod\nServerSignature Off")
    else:
        report.add(SEC_LEAKS, Level.OK, "Server не раскрывает версию", f"Server: {server}")

    names = ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")
    leaked = [f"{n}: {headers[n]}" for n in names if n in headers]
    if leaked:
        report.add(SEC_LEAKS, Level.WARNING, "Заголовки раскрывают технологии сайта",
                   "\n".join(leaked), why, "Удалите эти заголовки.",
                   "# PHP (php.ini)\nexpose_php = Off\n\n"
                   "// Express (Node.js)\napp.disable('x-powered-by');\n\n"
                   "# nginx перед приложением\nproxy_hide_header X-Powered-By;\n"
                   "fastcgi_hide_header X-Powered-By;\n\n"
                   '<!-- ASP.NET, web.config -->\n<httpRuntime enableVersionHeader="false" />')
    else:
        report.add(SEC_LEAKS, Level.OK, "X-Powered-By и похожие заголовки отсутствуют")


# ────────────────────────────────  Cookies  ─────────────────────────────────

SESSION_NAME = re.compile(r"sess|auth|token|jwt|login|remember|(^|[_.\-])sid($|[_.\-])", re.I)
CSRF_NAME = re.compile(r"csrf|xsrf", re.I)


def check_cookies(report: Report, raw_cookies: list[str]) -> None:
    cookies: dict[str, dict[str, str]] = {}
    for raw in raw_cookies:
        first, *rest = raw.split(";")
        name = first.partition("=")[0].strip()
        attrs = {}
        for part in rest:
            key, _, value = part.partition("=")
            attrs[key.strip().lower()] = value.strip()
        if name and attrs.get("max-age") not in ("0", "-1"):   # не удаление cookie
            cookies[name] = attrs

    if not cookies:
        report.add(SEC_COOKIES, Level.INFO, "Cookies не устанавливаются",
                   "На проверенной странице их нет. Cookies, появляющиеся после входа "
                   "в аккаунт, программа не видит.")
        return

    for name, attrs in cookies.items():
        is_csrf = bool(CSRF_NAME.search(name))
        sensitive = bool(SESSION_NAME.search(name)) and not is_csrf
        severity = Level.CRITICAL if sensitive else Level.WARNING
        level, problems = Level.OK, []

        if "secure" not in attrs:
            level = min(level, severity)
            problems.append("нет Secure: cookie может уйти по незашифрованному HTTP")
        if "httponly" not in attrs:
            if is_csrf:
                level = min(level, Level.INFO)
                problems.append("нет HttpOnly (для CSRF-токенов это часто сделано намеренно)")
            else:
                level = min(level, severity)
                problems.append("нет HttpOnly: cookie доступна JavaScript и может быть "
                                "украдена при XSS")
        same_site = attrs.get("samesite", "").lower()
        if same_site not in ("strict", "lax", "none"):
            level = min(level, Level.WARNING)
            problems.append("не задан корректный SameSite (защита от CSRF)")
        elif same_site == "none" and "secure" not in attrs:
            level = min(level, Level.WARNING)
            problems.append("SameSite=None без Secure: браузеры отклонят такую cookie")

        kind = " (похожа на сессионную)" if sensitive else ""
        if not problems:
            report.add(SEC_COOKIES, Level.OK, f"Cookie «{name}» защищена",
                       f"Secure, HttpOnly, SameSite={same_site.capitalize()}")
            continue
        report.add(SEC_COOKIES, level, f"Cookie «{name}»{kind}",
                   "\n".join("• " + p for p in problems),
                   "Флаги защищают cookie от перехвата, кражи скриптами и межсайтовых запросов.",
                   "Задайте флаги при установке cookie. HttpOnly не ставьте, только если "
                   "значение действительно должен читать JavaScript.",
                   f"Set-Cookie: {name}=<значение>; Path=/; Secure; HttpOnly; SameSite=Lax\n\n"
                   f"# nginx 1.19.3+, если приложение изменить нельзя\n"
                   f"proxy_cookie_flags {name} secure httponly samesite=lax;")


# ─────────────────────────────  Служебные файлы  ────────────────────────────

def fetch_text_file(client: httpx.Client, url: str) -> str | None:
    """Возвращает текст файла или None (в том числе для «мягкой» 404-страницы)."""
    page = fetch(client, url)
    body = page.body.lstrip("\ufeff \r\n\t")
    if (page.status != 200 or not body or body.startswith("<")
            or "text/html" in page.headers.get("content-type", "").lower()):
        return None
    return body


def check_robots(client: httpx.Client, report: Report, base: str) -> None:
    try:
        text = fetch_text_file(client, base + "/robots.txt")
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        report.add(SEC_FILES, Level.INFO, "Не удалось проверить robots.txt", str(exc))
        return
    if text is None:
        report.add(SEC_FILES, Level.INFO, "robots.txt не найден",
                   why="Это не уязвимость: файл нужен в основном поисковым роботам.",
                   fix="При желании добавьте файл в корень сайта.",
                   code=f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml")
        return
    report.add(SEC_FILES, Level.OK, "robots.txt доступен")
    disallowed = [line.split(":", 1)[1].strip() for line in text.splitlines()
                  if line.strip().lower().startswith("disallow:")]
    pattern = re.compile(r"admin|backup|private|secret|config|\.sql|\.bak|\.git|\.env", re.I)
    hits = [p for p in disallowed if pattern.search(p)]
    if hits:
        report.add(SEC_FILES, Level.INFO, "robots.txt упоминает служебные пути",
                   "\n".join(hits[:8]),
                   "Файл публичный: он подсказывает, где искать закрытые разделы, "
                   "и ничего не защищает.",
                   "Защищайте такие разделы авторизацией и не перечисляйте лишнее. "
                   "Программа эти адреса не открывает.")


def check_security_txt(client: httpx.Client, report: Report, base: str) -> None:
    now = datetime.now(timezone.utc)
    template = (f"# /.well-known/security.txt\nContact: mailto:security@{urlsplit(base).hostname}\n"
                f"Expires: {now.year + 1}-{now.month:02d}-01T00:00:00Z\n"
                f"Preferred-Languages: ru, en")
    why = "Через этот файл исследователи могут быстро сообщить вам об уязвимости."
    try:
        for path in ("/.well-known/security.txt", "/security.txt"):
            text = fetch_text_file(client, base + path)
            if text and re.search(r"^contact\s*:", text, re.I | re.M):
                break
        else:
            report.add(SEC_FILES, Level.INFO, "security.txt не найден", why=why,
                       fix="Рекомендуется добавить файл по стандарту RFC 9116.", code=template)
            return
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        report.add(SEC_FILES, Level.INFO, "Не удалось проверить security.txt", str(exc))
        return

    match = re.search(r"^expires\s*:\s*(\S+)", text, re.I | re.M)
    expires = None
    if match:
        try:
            expires = datetime.fromisoformat(match[1].upper().replace("Z", "+00:00"))
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if expires is None or expires < now:
        report.add(SEC_FILES, Level.WARNING, "security.txt устарел или без корректного Expires",
                   path, why, "Укажите актуальное поле Expires (дату в будущем).", template)
    else:
        report.add(SEC_FILES, Level.OK, "security.txt заполнен", path)


# ──────────────────────────────  Сканирование  ──────────────────────────────

def load_page(url: str, trusted: bool) -> tuple[Page, bool]:
    """Если сертификат недоверенный, страницу всё равно читаем (только чтение)."""
    if trusted:
        try:
            with make_client(build_ssl_context()) as client:
                return fetch(client, url), True
        except httpx.ConnectError as exc:
            if "CERTIFICATE_VERIFY_FAILED" not in str(exc):
                raise
    with make_client(False) as client:
        return fetch(client, url), False


def scan(raw_url: str, progress=lambda message: None) -> Report:
    url = normalize_url(raw_url)
    scheme_guessed = "://" not in raw_url
    report = Report(url)
    parts = urlsplit(url)
    host = parts.hostname

    tls = None
    if parts.scheme == "https":
        progress("Проверяю SSL/TLS-сертификат…")
        tls = run_tls_check(report, host, parts.port or 443)

    progress("Загружаю страницу…")
    try:
        try:
            page, verified = load_page(url, tls is None or tls.verified)
        except httpx.TransportError:
            # Адрес без схемы, а HTTPS не отвечает: пробуем обычный HTTP.
            if not scheme_guessed:
                raise
            url = "http://" + url[len("https://"):]
            page, verified = load_page(url, True)
            if page.url.startswith("http://"):
                report.findings.clear()   # до этого были только ошибки TLS
                report.add(SEC_TLS, Level.CRITICAL, "HTTPS не работает",
                           "Сайт открылся только по незашифрованному HTTP.",
                           "Все данные, включая пароли, передаются открытым текстом.",
                           "Установите сертификат и включите HTTPS.",
                           f"sudo certbot --nginx -d {host}")
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        raise ScanError(explain_error(exc, url)) from exc

    final = urlsplit(page.url)
    is_https = final.scheme == "https"
    report.final_url, report.status = page.url, page.status
    final_port = final.port or (443 if is_https else 80)

    # Если нас перенаправили на другой хост, проверяем и его сертификат.
    checked_first = parts.scheme == "https" and (final.hostname, final_port) == (host, parts.port or 443)
    final_tls = tls if checked_first else None
    if is_https and not checked_first:
        final_tls = run_tls_check(report, final.hostname, final_port)

    if not verified and not any(f.section == SEC_TLS and f.level == Level.CRITICAL
                                for f in report.findings):
        report.add(SEC_TLS, Level.CRITICAL, "Ошибка проверки сертификата при загрузке",
                   "Где-то в цепочке перенаправлений сервер предъявил недоверенный сертификат.",
                   "Трафик могут перехватить.", "Проверьте сертификаты всех доменов сайта.")
    elif is_https and verified and final_tls is None:
        report.add(SEC_TLS, Level.INFO, "Подробности сертификата получить не удалось",
                   "Основной запрос проверку доверия прошёл (возможно, соединение идёт через прокси).")

    if not is_https:
        if not any(f.title == "HTTPS не работает" for f in report.findings):
            report.add(SEC_TLS, Level.CRITICAL, "Страница открывается без HTTPS",
                       f"Конечный адрес: {page.url}",
                       "Данные передаются открытым текстом: их можно прочитать и подменить.",
                       "Включите HTTPS и перенаправляйте на него весь HTTP-трафик.",
                       f"sudo certbot --nginx -d {final.hostname} --redirect")

    if final.hostname != host:
        report.add(SEC_GENERAL, Level.INFO, "Сайт перенаправил на другой адрес",
                   f"Заголовки и cookies проверены для конечной страницы: {page.url}")
    if page.status >= 400:
        report.add(SEC_GENERAL, Level.WARNING, f"Сервер вернул код {page.status}",
                   "Это может быть страница ошибки или защиты от ботов. Результаты по "
                   "заголовкам и cookies могут не отражать настройки основного сайта.")

    progress("Анализирую заголовки и cookies…")
    meta = MetaParser()
    meta.feed(page.body)
    check_hsts(report, page.headers, is_https)
    check_csp(report, page.headers, meta)
    check_framing(report, page.headers)
    check_nosniff(report, page.headers)
    check_referrer(report, page.headers, meta)
    check_disclosure(report, page.headers)
    check_cookies(report, page.cookies)

    base = f"{final.scheme}://{final.netloc}"
    with make_client(build_ssl_context() if verified else False) as client:
        if is_https and final.port in (None, 443) and parts.port in (None, 443, 80):
            progress("Проверяю перенаправление с HTTP на HTTPS…")
            check_http_redirect(client, report, host)
        progress("Проверяю robots.txt и security.txt…")
        check_robots(client, report, base)
        check_security_txt(client, report, base)
    return report


# ────────────────────────────────  HTML-отчёт  ──────────────────────────────

def esc(text: str, limit: int = 700) -> str:
    """Всё, что пришло от сервера, обязательно экранируется."""
    if len(text) > limit:
        text = text[:limit] + "…"
    return html.escape(text).replace("\n", "<br>")


def render_card(item: Finding) -> str:
    label, color = LEVEL_STYLE[item.level]
    body = (f'<span style="color:{color}; font-weight:bold;">● {label}</span>'
            f'&nbsp;&nbsp;<span style="font-weight:bold;">{esc(item.title)}</span>')
    if item.details:
        body += f'<br><span style="color:#aab3c5;">{esc(item.details)}</span>'
    if item.why:
        body += f'<br><b>Почему важно:</b> {esc(item.why)}'
    if item.fix:
        body += f'<br><b>Как исправить:</b> {esc(item.fix)}'
    if item.code:
        body += (f'<pre style="white-space:pre-wrap; color:#9fe3c0; '
                 f'font-family:Consolas,monospace;">{html.escape(item.code)}</pre>')
    return ('<table width="100%" cellspacing="0" cellpadding="11" style="margin-bottom:8px;">'
            f'<tr><td bgcolor="#1d2330">{body}</td></tr></table>')


def verdict(report: Report) -> tuple[str, str]:
    if report.count(Level.CRITICAL):
        return "Высокий риск: есть критичные проблемы", LEVEL_STYLE[Level.CRITICAL][1]
    if report.count(Level.WARNING):
        return "Есть что улучшить", LEVEL_STYLE[Level.WARNING][1]
    return "Базовые настройки в порядке", LEVEL_STYLE[Level.OK][1]


def render_report(report: Report, only_problems: bool = False) -> str:
    text, color = verdict(report)
    out = [f'<h2 style="color:{color};">{text}</h2>',
           f'<p style="color:#aab3c5;">Адрес: {esc(report.url)}<br>'
           f'Конечный адрес: {esc(report.final_url)} (код {report.status})<br>'
           f'Дата проверки: {report.created:%d.%m.%Y %H:%M}</p>']
    for section in SECTION_ORDER:
        items = [f for f in report.findings if f.section == section
                 and (not only_problems or f.level <= Level.WARNING)]
        if items:
            out.append(f"<h3>{section}</h3>")
            out += [render_card(f) for f in sorted(items, key=lambda f: f.level)]
    out.append('<p style="color:#7f8aa0;">Это пассивная проверка настроек, а не поиск '
               'уязвимостей в коде. Отметка «Норма» не гарантирует, что сайт защищён.</p>')
    return "".join(out)


# ──────────────────────────────────  GUI  ───────────────────────────────────

STYLE = """
QWidget { background: #11151d; color: #e7eaf1; font-family: "Segoe UI"; font-size: 10.5pt; }
QLabel#title { font-size: 18pt; font-weight: 600; }
QLabel#muted { color: #8b95aa; }
QLineEdit { background: #1d2330; border: 1px solid #333d52; border-radius: 8px; padding: 9px 12px; }
QLineEdit:focus { border-color: #4c8dff; }
QPushButton { background: #2a3345; border: none; border-radius: 8px; padding: 10px 18px; }
QPushButton:hover { background: #354057; }
QPushButton#primary { background: #3b7cf5; color: white; font-weight: 600; }
QPushButton#primary:hover { background: #538cf7; }
QPushButton:disabled, QPushButton#primary:disabled { background: #222938; color: #687187; }
QTextBrowser { background: #161b26; border: 1px solid #262e3f; border-radius: 10px; padding: 10px; }
QProgressBar { background: #1d2330; border: none; border-radius: 2px; }
QProgressBar::chunk { background: #3b7cf5; border-radius: 2px; }
QCheckBox::indicator { width: 14px; height: 14px; border: 1px solid #66728f; border-radius: 4px; background: #1d2330; }
QCheckBox::indicator:checked { background: #3b7cf5; border-color: #9dbdfb; }
QScrollBar:vertical { background: transparent; width: 10px; }
QScrollBar::handle:vertical { background: #3a4560; border-radius: 5px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
"""

WELCOME = """
<h3>Как пользоваться</h3>
<p>Введите адрес сайта и нажмите «Проверить» (или Enter).</p>
<p style="color:#aab3c5;">Будут проверены HTTPS и сертификат, защитные заголовки,
раскрытие версий ПО, флаги cookies, robots.txt и security.txt.
Выполняются только обычные GET-запросы.</p>
"""


class Signals(QObject):
    progress = pyqtSignal(str)
    done = pyqtSignal(object)
    failed = pyqtSignal(str)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Анализатор базовой безопасности сайтов")
        self.resize(1000, 760)
        self.report: Report | None = None
        self.busy = False

        self.signals = Signals()
        self.signals.progress.connect(self.on_progress)
        self.signals.done.connect(self.on_done)
        self.signals.failed.connect(self.on_failed)

        title = QLabel("Проверка безопасности сайта", objectName="title")
        subtitle = QLabel("Пассивный анализ конфигурации веб-сервера", objectName="muted")

        self.url_edit = QLineEdit(placeholderText="example.com или https://example.com")
        self.url_edit.returnPressed.connect(self.start_scan)
        self.scan_button = QPushButton("Проверить", objectName="primary")
        self.scan_button.clicked.connect(self.start_scan)
        self.save_button = QPushButton("Сохранить отчёт")
        self.save_button.clicked.connect(self.save_report)
        self.save_button.setEnabled(False)

        input_row = QHBoxLayout()
        input_row.addWidget(self.url_edit, 1)
        input_row.addWidget(self.scan_button)
        input_row.addWidget(self.save_button)

        counters_row = QHBoxLayout()
        self.counters: dict[Level, QLabel] = {}
        for level in Level:
            label = QLabel(alignment=Qt.AlignmentFlag.AlignCenter)
            self.counters[level] = label
            counters_row.addWidget(label, 1)
        self.update_counters()

        self.progress_bar = QProgressBar(textVisible=False)
        self.progress_bar.setFixedHeight(4)
        self.progress_bar.setRange(0, 1)

        self.status_label = QLabel("Готово к проверке", objectName="muted")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        self.filter_box = QCheckBox("Только проблемы")
        self.filter_box.toggled.connect(self.show_report)
        status_row = QHBoxLayout()
        status_row.addWidget(self.status_label, 1)
        status_row.addWidget(self.filter_box)

        self.output = QTextBrowser()
        self.output.setOpenLinks(False)
        self.output.setHtml(WELCOME)

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 14, 18, 18)
        layout.setSpacing(10)
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addLayout(input_row)
        layout.addLayout(counters_row)
        layout.addWidget(self.progress_bar)
        layout.addLayout(status_row)
        layout.addWidget(self.output, 1)
        central = QWidget()
        central.setLayout(layout)
        self.setCentralWidget(central)

    def update_counters(self):
        names = {Level.CRITICAL: "Критично", Level.WARNING: "Предупреждения",
                 Level.INFO: "Информация", Level.OK: "Норма"}
        for level, label in self.counters.items():
            color = LEVEL_STYLE[level][1]
            value = str(self.report.count(level)) if self.report else "–"
            label.setText(f"{names[level]}:  {value}")
            label.setStyleSheet(f"background:#1d2330; color:{color}; font-weight:600;"
                                f"border-radius:8px; padding:9px;")

    def set_busy(self, busy: bool):
        self.busy = busy
        self.scan_button.setEnabled(not busy)
        self.url_edit.setReadOnly(busy)
        self.save_button.setEnabled(not busy and self.report is not None)
        self.progress_bar.setRange(0, 0 if busy else 1)   # 0..0 — «бегущая» полоса

    def start_scan(self):
        if self.busy:
            return
        text = self.url_edit.text().strip()
        try:
            normalize_url(text)
        except ScanError as exc:
            self.status_label.setText(str(exc))
            QMessageBox.warning(self, "Неверный адрес", str(exc))
            return
        self.report = None
        self.update_counters()
        self.output.clear()
        self.set_busy(True)
        threading.Thread(target=self.worker, args=(text,), daemon=True).start()

    def worker(self, url: str):
        """Выполняется в фоновом потоке: виджеты отсюда не трогаем."""
        try:
            report = scan(url, self.signals.progress.emit)
        except ScanError as exc:
            self.signals.failed.emit(str(exc))
        except Exception as exc:   # интерфейс не должен остаться «занятым»
            traceback.print_exc()
            self.signals.failed.emit(f"Непредвиденная ошибка: {type(exc).__name__}: {exc}")
        else:
            self.signals.done.emit(report)

    def on_progress(self, message: str):
        self.status_label.setText(message)

    def on_done(self, report: Report):
        self.report = report
        self.set_busy(False)
        self.update_counters()
        self.status_label.setText("Проверка завершена")
        self.show_report()

    def on_failed(self, message: str):
        self.set_busy(False)
        self.status_label.setText("Проверка не выполнена")
        self.output.setHtml(f'<h3 style="color:#ff5c6c;">Не удалось проверить сайт</h3>'
                            f'<p>{esc(message)}</p>')

    def show_report(self):
        if self.report:
            self.output.setHtml(render_report(self.report, self.filter_box.isChecked()))

    def save_report(self):
        if not self.report:
            return
        host = re.sub(r"[^\w.-]", "_", urlsplit(self.report.url).hostname or "site")
        default = f"report_{host}_{self.report.created:%Y-%m-%d}.html"
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить отчёт", default, "HTML (*.html)")
        if not path:
            return
        document = ('<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
                    '<title>Отчёт о проверке</title></head>'
                    '<body style="background:#11151d; color:#e7eaf1; max-width:900px; '
                    'margin:24px auto; padding:0 16px; font-family:Segoe UI,sans-serif;">'
                    f'{render_report(self.report)}</body></html>')
        try:
            with open(path, "w", encoding="utf-8") as file:
                file.write(document)
        except OSError as exc:
            QMessageBox.critical(self, "Ошибка сохранения", str(exc))
        else:
            self.status_label.setText(f"Отчёт сохранён: {path}")


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
