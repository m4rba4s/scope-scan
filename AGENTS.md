# ScopeScan Engine v2.6 -> v3.0 - Master Engineering Specification & AI Agent Ruleset (SSOT)

> **Назначение документа.** Единый источник истины (Single Source of Truth) для любой AI-модели и инженера, дорабатывающих ScopeScan (`low-level-labs.org`). Документ фиксирует **фундаментальные инварианты**, **границы модулей**, **контракты безопасности и wire-телеметрии**, **бюджеты производительности** и **Definition of Done**. Нарушение любого `MUST`-правила или наличие антипаттерна из раздела 15 = автоматический отказ (blocking defect).

---

## 0. Область действия, не-цели и P0-блокеры продакшена

### Входит в проект
Пассивный аудит периметра (HTTP/TLS/DNS/Hygiene), Low-Level Wire Inspector (TLS `ServerHello`/JA4S/PQC, HTTP/2 `SETTINGS`, QUIC/HTTP3 UDP, Linux `TCP_INFO`, Dual-Stack parity), Verified-Owner Level 2 Deep Audit, CISA KEV & CVE Intelligence Hub, контекстный 10-Stack Hardening Patch Kit, браузерные ASLR/KASLR Labs, API v1, SPA UI и production-деплой.

### Не входит (строго запрещено реализовывать)
* Активное эксплуатирование (SQLi, XSS, RCE, brute-force, directory fuzzing без верификации владения).
* Сканирование внутренних/непубличных сетей (RFC1918, loopback, CGNAT, link-local, metadata, NAT64, ULA), `.gov`, `.mil`, `.edu.cn` и любых доменов/IP из `optout.txt`.
* Хранение PII, значений сторонних cookies, `Authorization`-заголовков и полных тел HTTP-ответов.
* Выполнение или небезопасная десериализация внешних фидов (`eval`, `exec`, `pickle`, `yaml.unsafe_load`).

### P0-блокеры текущего продакшена (закрыть первым PR до любых новых фич)
1. **Противоречие скоринга `robots.txt`:** устранить баг, при котором `Sensitive Paths in robots.txt` выдает `WARN (-4 pts)` за `/api/`, а `Web Disclosure & Hygiene` в том же отчете пишет `no sensitive paths leaked in robots.txt (PASS)`. Единый источник истины по `robots.txt` в `CheckRegistry`.
2. **Бейдж CISA KEV в шапке:** разделить счетчики полного зеркала CISA KEV и curated web-правил (вместо вводящего в заблуждение `4 CISA KEV` выводить `KEV: 1,2xx synced | Web Rules: N`).
3. **Выпил `style-src-attr 'unsafe-inline'` и обрезки CSP:** убрать все inline `style="..."` из HTML/JS, перенести стилизацию в CSS-классы/data-атрибуты, удалить `style-src-attr 'unsafe-inline'` из CSP-заголовка, починить отображение полной/корректно усеченной строки CSP в карточке финдинга.
4. **Честный Dogfooding `A+ (100/100)` на `low-level-labs.org`:** включить редирект 80->443 на edge, добавить DMARC и CAA DNS-записи, вычистить ложные сигналы в `robots.txt`. Никаких whitelist-костылей в скорере.
5. **UX шапки и истории:** развести 6 основных вкладок и утилитарные кнопки (`Labs`, `Architecture`, `PDF`) по разным кластерам; в блоке `Domain Score History` автоматически подгружать последний домен из текущей сессии вместо пустого состояния.

---

## 1. Фундаментальные инварианты (MUST-правила)

Любая фича, требующая нарушения хотя бы одного инварианта, не реализуется.

| ID | Инвариант | Автоматическая проверка в CI |
| :--- | :--- | :--- |
| **I1** | **Zero Core Dependencies.** Runtime (`server.py`, `scopescan/*`) работает строго на Python 3.11+ stdlib + SQLite3. Файла runtime `requirements.txt` нет. Dev-утилиты (`ruff`, `mypy`, `bandit`) изолированы в `requirements-dev.txt`. | `scripts/check_stdlib_only.py` (AST-проверка импортов) |
| **I2** | **SSRF-Proof by Construction.** Любой исходящий TCP/UDP/TLS/HTTP-вызов идет через `net.resolve_and_pin()`. Однократный DNS-резолв на hop, валидация всех A/AAAA (включая IPv4-mapped IPv6), коннект строго к pinned IP с сохранением `Host` и TLS SNI. | `tests/test_ssrf.py` (100% pass) |
| **I3** | **Zero Hostile HTML Injection (Anti-XSS).** Целевой сервер считается враждебным. Полный запрет на `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` на фронтенде. Рендер только через `textContent` / `createElement` + валидация URL-схем (`http:`/`https:`). | `scripts/verify_frontend_safety.py` |
| **I4** | **No Active Evidence on `/r/<token>`.** Публичные capability-пермалинки отдают строго пассивный срез. Level 2 Deep Audit никогда не публикуется на `/r/` и хранится отдельно. | `tests/test_permalink.py::test_no_deep_data` |
| **I5** | **Deterministic Pure Scoring.** `scorer.score(features)` - чистая детерминированная функция без I/O, `time`, `random` и зависимости от порядка ключей. Бэкенд и What-If ROI используют идентичную формулу. | `tests/test_scoring_determinism.py` (1000x fuzz) |
| **I6** | **Strict Hash-Locked CSP.** Ноль `'unsafe-inline'`, ноль `'unsafe-eval'`, ноль `style-src-attr 'unsafe-inline'`. SHA-256 хэши inline-блоков считаются из сборки и сверяются при старте и в CI. | `scripts/verify_csp.py` |
| **I7** | **Fail-Closed & Graceful Degradation.** Ошибка парсинга бинарного пакета, таймаут одного из воркеров или неподдерживаемая ОС возвращают `status: "unavailable"` / `"timed_out"` с кодом причины, но никогда не 500 и не молчаливый `pass`. | `tests/test_wire_failclosed.py` |
| **I8** | **Zero Secrets / PII in Logs & DB.** Токены, куки, `Authorization`, raw permalink tokens и полные тела ответов никогда не пишутся в логи и БД. В БД хранятся только `sha256` токенов/nonce и санитизированные evidence. | `tests/test_sanitization.py` + `grep` в CI |
| **I9** | **Cross-Worker SQLite Rate Limits & Singleflight.** Лимиты разделяются между воркерами через SQLite WAL. Параллельные запросы к одному домену схлопываются через in-memory Singleflight. | `tests/test_ratelimit.py` + `tests/test_singleflight.py` |
| **I10** | **Bounded Resources & Zero Leaks.** Все сетевые чтения и декомпрессия имеют жесткие лимиты байт и времени; сервер использует ограниченный пул потоков; ноль `ResourceWarning` по сокетам и SQLite. | `python3 -W error::ResourceWarning` + `stress_test.py` |
| **I11** | **Versioned API & Idempotent GET.** Все API под `/api/v1/...`. Ни один `GET` не мутирует состояние. В `--mode saas` локальные/админские роуты возвращают `403 Forbidden`. | `tests/test_api_contract.py` |
| **I12** | **Offline-Reproducible CI.** Все unit-тесты не зависят от живого интернета (строго локальные сокет-фикстуры и байтовые векторы). | CI запускается с отключенным внешним egress для unit-джобы |

---

## 2. Спецификация безопасности и анти-абьюза

### 2.1. SSRF, DNS Rebinding и Redirect Hygiene (`scopescan/net.py`)
```python
def resolve_and_pin(host: str, port: int = 443) -> list[tuple[str, int]]:
    """
    MUST:
    1. Нормализовать IDNA (punycode), удалить trailing dot, отклонить IP-литералы,
       single-label имена, пустые метки, нестандартные порты (разрешены только 80, 443).
    2. Проверить домен по hard-blocklist (.gov, .mil, .edu.cn) и optout.txt.
    3. Вызвать socket.getaddrinfo(host, port, AF_UNSPEC, SOCK_STREAM) ровно ОДИН раз.
    4. Распаковать IPv4-mapped IPv6 (ip.ipv4_mapped) и проверить КАЖДЫЙ IP:
       - запретить 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
         192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24,
         224/4, 240/4, ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8,
         64:ff9b::/96, 2001:db8::/32, 2002::/16, ::ffff:0:0/96.
       - финальный фильтр: ip.is_global and not (ip.is_private or ip.is_loopback
         or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified).
       - проверить КАЖДЫЙ IP по IP/CIDR-записям из optout.txt.
    5. Если заблокирован ХОТЯ БЫ ОДИН возвращенный IP -> отклонить весь хост (fail-closed).
    """
```

* **Сокеты и TLS (Python 3.11/3.12+ compliant):**
  * Соединение открывается строго через `socket.create_connection((pinned_ip, port), timeout=...)`.
  * TLS-обертка строго через `ctx = ssl.create_default_context(); tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)` (устаревший `ssl.wrap_socket` запрещен).
  * HTTP-запрос формируется через `http.client` с кастомным `HTTPConnection`/`HTTPSConnection`, подменяющим `connect()` на pinned IP и явно задающим заголовок `Host: <host>`.
* **Редиректы:** максимум 3 хопа, только **same-root HTTPS** (собственный eTLD+1 сплиттер на константном списке public suffixes ~150+ записей без внешних зависимостей). Каждый хоп заново проходит `resolve_and_pin()`. Downgrade `https:// -> http://` запрещен.

### 2.2. Защита от Tarpit, Slowloris и Decompression Bombs

Целевой сервер может отдавать 1 байт/сек или слать zip-бомбу. Обязательные лимиты:

* Connect timeout: `2.0s`, Read timeout: `2.5s`, Per-probe deadline: `4.0s`, Hard total scan timeout: `8.0s` (возврат `partial: true`).
* Max HTTP headers: `16 KB`, max headers count: `100`.
* Max HTML body read: `256 KB` (потоковое чтение чанками, запрещен безусловный `.read()`).
* Max `robots.txt` / `security.txt`: `32 KB`.
* **Decompression bomb guard:** `gzip`/`deflate` распаковываются потоково через `zlib.decompressobj` с жестким порогом выходного буфера `512 KB` (`max_length`). При превышении - немедленный обрыв и флаг `body_truncated: true`.
* Max raw TLS capture: `16 KB`; max HTTP/2 frame payload: `16 KB`.
* Все бинарные парсеры работают через `memoryview` + `struct.unpack_from` с проверкой границ `if offset + size > len(mv)` до каждого чтения. Рекурсивный парсинг запрещен.

### 2.3. Strict CSP и обязательные HTTP-заголовки портала

Формируется в `scopescan/http_headers.py::build_csp()`:

```http
Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; img-src 'self' data:; style-src 'self' 'sha256-<hash>'; script-src 'self' 'sha256-<hash>'; connect-src 'self'
```

Обязательный набор заголовков на ответах портала:

| Заголовок | Значение |
| --- | --- |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=(), payment=(), usb=()` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | `require-corp` |
| `Cache-Control` (HTML / `/api/*` / `/r/*`) | `no-store` |
| `X-Robots-Tag` (`/r/<token>`) | `noindex, nofollow, noarchive` |
| `Server` | `ScopeScan/2.6` (без версии Python/OS) |

### 2.4. Permalinks (128-bit Capability URLs)

* Генерация: `secrets.token_urlsafe(16)` (128 бит энтропии), URL `/r/<token>`.
* В SQLite хранится только `sha256(token)` (raw token не сохраняется на диске).
* Содержимое: строго пассивный санитизированный срез (`headers_subset`, `tls_summary`, `dns_summary`, `wire_summary`, `score`, `grade`).
* TTL: 90 дней, фоновая очистка по расписанию (CASCADE).

### 2.5. Верификация владения (Level 2 Verified Deep Audit)

* Два взаимозаменяемых метода (оба `MUST` поддерживаться):
  1. **DNS TXT:** `_scopescan.<domain>` содержит `scopescan-verify=<32-hex-nonce>`.
  2. **HTTPS file:** `https://<domain>/.well-known/scopescan-verify.txt` содержит тот же nonce (через `resolve_and_pin`, без редиректов на чужой домен).
* Nonce: `secrets.token_hex(16)`, хранится как `sha256(nonce)`, TTL 30 мин, одноразовый (инвалидация сразу после успеха), сравнение строго через `hmac.compare_digest`.
* Rate limit: `5 starts / 24h / IP`.

### 2.6. Level 2 Deep Audit: 3-Canary SimHash Soft-404 Calibration

Перед запуском неразрушающих проб (`/.env`, `/.git/HEAD`, `/static../.env`, `/assets../.env`, `/server-status`, directory listing) с `--path-as-is`:

1. Проверить `robots.txt` - если в корне `Disallow: /` для `User-Agent: *`, в `--mode saas` deep audit отклоняется.
2. Запросить 3 случайных несуществующих канареечных пути: `/<rand16>`, `/<rand16>.env`, `/<rand16>/<rand8>`.
3. Для каждой канарейки снять профиль: `(status_code, content_type, body_len, normalized_sha256, simhash64)` (64-битный SimHash реализуется в ~25 строк чистого Python после вырезания отраженного URL/timestamp).
4. **Критерий True Positive:** проба фиксируется как реальная находка ТОЛЬКО если отклоняется от канареечного профиля (статус/CT или расстояние Хэмминга SimHash выше порога) **И** проходит контентный валидатор сигнатуры (например, `ref: refs/heads/` для `/.git/HEAD`, валидные `KEY=VALUE` строки для `/.env`, маркеры `Apache Server Status` для `/server-status`).

### 2.7. Блоклисты и анти-абьюз

* `optout.txt` поддерживает домены, wildcard-суффиксы и IP/CIDR; горячая перезагрузка по `mtime`.
* Прозрачный `User-Agent`: `ScopeScan/<ver> (+https://low-level-labs.org/abuse)`.
* Тройной контур лимитов: per-IP/subnet, per-target domain (`MAX_SCANS_PER_TARGET_HOUR`), global unique targets/hour.
* `X-Forwarded-For` / `CF-Connecting-IP` принимаются ТОЛЬКО при `TRUSTED_PROXY=1` и совпадении `peer_ip` с `PROXY_ALLOWLIST` (CIDR). Иначе используется `remote_addr`.

---

## 3. Архитектура и строгие границы модулей

```text
scopescan/
├── net.py            # [L0] SSRF, IDNA, eTLD+1, DNS pin, pinned HTTP/TLS sockets, byte/zlib caps
├── db.py             # [L0] SQLite WAL pool, pragmas, schema migrations, purge/checkpoint
├── singleflight.py   # [L0] In-memory request coalescing (threading.Event) + cooldowns
├── ratelimit.py      # [L1] Cross-worker SQLite sliding/fixed windows + anti-abuse caps
├── wire.py           # [L1] TLS ServerHello, JA4S/JA3S, PQC, Downgrade Sentinel, H2 SETTINGS, TCP_INFO
├── wire_quic.py      # [L1] Zero-dep QUIC/HTTP3 UDP Version Negotiation + HTTPS RR (ECH) probe
├── http_audit.py     # [L2] OWASP headers, cookies, CORS, 80->443 redirect, robots.txt, security.txt
├── tls_audit.py      # [L2] Cert chain, SAN, expiry, cipher, OCSP stapling, SCTs, PQC summary
├── dns_audit.py      # [L2] SPF, DMARC, CAA, MX, MTA-STS, HTTPS/SVCB RR (пассивно)
├── deep_audit.py     # [L2] Verified-only 3-Canary SimHash Soft-404 + non-destructive probes
├── scorer.py         # [L3] Pure deterministic CheckRegistry + score() + What-If ROI engine
├── cve.py            # [L3] CISA KEV atomic sync, curated web rules, backport confidence, Sigma/WAF gen
├── patches.py        # [L3] Context-aware 10-stack patch kit + SARIF 2.1.0 + Markdown export
├── permalink.py      # [L3] 128-bit token create/resolve/purge (sha256 only)
├── verify.py         # [L3] DNS TXT + HTTPS .well-known ownership proof
├── http_headers.py   # [L3] CSP builder, SHA-256 registry, security headers
├── web/src/          # Исходники UI (index.tpl.html, app.css, app.js, wire_ui.js, messages/*.json)
└── server.py         # [L4] Bounded-thread HTTP/1.1 server, router, API v1, SSE stream, /healthz, /metrics
scripts/
├── build_assets.py   # Zero-dep сборка UI, расчет SHA-256 CSP, проверка отсутствия innerHTML/style=
├── verify_csp.py     # CI-валидатор соответствия HTML <-> CSP headers
└── check_stdlib_only.py
```

**Правила зависимостей:** строго ациклический граф `L4 -> L3 -> L2 -> L1 -> L0`.

* `scorer.py` не импортирует сетевые модули и БД; принимает только словарь примитивов `features`.
* Аудиторы (`http_audit`, `tls_audit`, `dns_audit`, `wire`) собирают факты, но не выставляют баллы.
* Ни один модуль, кроме `net.py`, не вызывает `socket.create_connection` или `urllib` напрямую.

---

## 4. Спецификация Low-Level Wire Inspector (`wire.py`, `wire_quic.py`)

### 4.1. TLS 1.2 / 1.3 `ServerHello` Dissector

* Разбор RFC 8446 / RFC 5246 поверх сырого TCP-сокета к pinned IP: Record Layer (5B) -> Handshake Header (4B) -> `ServerHello` body.
* Извлечение: `legacy_version`, `random[32]`, `session_id`, `cipher_suite`, `compression_method`, `extensions[]` с фиксацией точных байтовых смещений `(offset, length)` для каждого поля и расширения.
* Обязательные расширения:
  * `0x002b` (`supported_versions`),
  * `0x0033` (`key_share`): четко различать `0x11ec` (`X25519MLKEM768`, NIST FIPS 203), `0x11eb` (`SecP256r1MLKEM768`) и устаревший `0x6399` (`X25519Kyber768Draft00`),
  * `0x0010` (`ALPN`), `0x0000` (`SNI`), `0x0005` (`status_request` / OCSP Stapling), `0x0012` (`signed_certificate_timestamp` / CT RFC 6962), `0x000d` (`signature_algorithms`).
* **TLS 1.3 Downgrade Sentinel Check (RFC 8446 §4.1.3):** проверка последних 8 байт `ServerHello.Random` на `44 4F 57 4E 47 52 44 01` (TLS 1.2 sentinel) и `...00` (TLS 1.1 sentinel).
* Константные таблицы `TLS_CIPHERS` и `TLS_EXT_TYPES` со ссылками на IANA в комментариях.

### 4.2. JA4S & JA3S (FoxIO Spec)

* Строгое соответствие `FoxIO JA4S` (`<proto><ver><ext_count><alpn>_<cipher>_<ext_hash>`), lowercase.
* Обязательная фильтрация всех GREASE-значений (`0x?a?a`, RFC 8701) перед подсчетом расширений и хэшированием.
* Обязательные бинарные фикстуры в `tests/test_wire_tls.py`: TLS 1.3 + `h2` + ML-KEM, TLS 1.2 без ALPN, `ServerHello` с GREASE, усеченный пакет, переполнение длины.

### 4.3. HTTP/2 Binary `SETTINGS` & Flow Control

* После TLS-рукопожатия с ALPN `h2` отправляется клиентский preface `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` + пустой `SETTINGS` фрейм (единственная активная преамбула в пассивном скане, state сервера не мутирует).
* Парсинг RFC 9113 §6.5.2: `HEADER_TABLE_SIZE(1)`, `ENABLE_PUSH(2)`, `MAX_CONCURRENT_STREAMS(3)`, `INITIAL_WINDOW_SIZE(4)`, `MAX_FRAME_SIZE(5)`, `MAX_HEADER_LIST_SIZE(6)` + `WINDOW_UPDATE`.
* Эвристики безопасности:
  * `MAX_CONCURRENT_STREAMS > 256` или не задан -> предупреждение по `CVE-2023-44487` (HTTP/2 Rapid Reset / DoS);
  * `HEADER_TABLE_SIZE > 65536` -> риск HPACK memory pressure;
  * `ENABLE_PUSH != 0` -> устаревший/избыточный push.

### 4.4. Zero-Dep QUIC / HTTP/3 Raw UDP Prober (`wire_quic.py`, v3.0)

* Пассивный анализ `Alt-Svc` (`h3=`) и DNS `HTTPS` RR (Type 65: `alpn`, `ipv4hint`, `ipv6hint`, **ECH / `ech=` наличие Encrypted Client Hello**).
* **Zero-dep UDP Version Negotiation Probe:** на чистом `socket.SOCK_DGRAM` (UDP:443 к pinned IP) отправляется 1200-байтный QUIC Long Header packet (RFC 9000 §14.1) с GREASE-версией `0x1a2a3a4a` (не требует AES-GCM в stdlib).
* Любой живой QUIC-сервер отвечает открытым **RFC 9000 Version Negotiation Packet**. Парсер через `struct.unpack_from` извлекает: доступность UDP/443, список поддерживаемых версий (`0x00000001` QUIC v1, `0x6b3343cf` QUIC v2), UDP RTT в микросекундах и усеченный hex-дамп.

### 4.5. Dual-Stack Perimeter Parity (IPv4 vs IPv6 Drift, v3.0)

* Если домен резолвится одновременно в `A` и `AAAA`, выполняется легковесная сверка обоих стеков:
  * совпадение CDN/edge-сигнатуры (выявление утечки голого origin по IPv6 при IPv4 за Cloudflare/CDN);
  * совпадение TLS-версии, сертификата (fingerprint) и критичных заголовков (HSTS/CSP).
* При расхождении - отдельный finding `HIGH / WARN: dual-stack-drift`.

### 4.6. Linux Kernel `TCP_INFO` (ABI-Safe)

* `getsockopt(SOL_TCP, TCP_INFO, 256)` с проверкой `sys.platform == "linux"` и фактической длины `len(raw)` перед распаковкой.
* Базовый layout (104 байта, Linux 2.6-6.x): `tcpi_rtt`, `tcpi_rttvar`, `tcpi_snd_mss`, `tcpi_rcv_mss`, `tcpi_pmtu`, `tcpi_snd_cwnd`, `tcpi_snd_wscale`, `tcpi_rcv_wscale`, `tcpi_options` (`TIMESTAMPS`, `SACK`, `WSCALE`, `ECN`, `SYN_DATA`).
* Вычислять оценочный `BDP = cwnd * mss`. На macOS/BSD/Windows - чистый `status: "unavailable", reason: "linux-only"`.

### 4.7. Hex-дамп и байтовая разметка

* O(n) форматирование через `bytes.hex()` + срезы (никакого побайтового `str.join` в циклах).
* В JSON API отдается максимум `256 bytes` + `{truncated: bool, total_len: int, spans: [{label, offset, length}]}` для интерактивной подсветки полей (`key_share`, `cipher_suite`, `JA4S`) в UI. Non-printable байты (`< 0x20` или `> 0x7e`) заменяются на `.`.

---

## 5. Детерминированный Scoring Engine (`scorer.py`)

### 5.1. Категории и веса (Сумма = 100)

| Категория | Макс. вес | Что оценивается |
| --- | --- | --- |
| **OWASP Secure Headers (OSHP)** | 30 | HSTS, CSP, XFO/frame-ancestors, XCTO, Referrer/Permissions-Policy, COOP/CORP |
| **TLS & Crypto** | 20 | TLS >= 1.2, AEAD, срок/цепочка сертификата, PQC ML-KEM (бонус/статус), OCSP/SCT |
| **DNS Email & CA Auth** | 15 | SPF, DMARC, CAA, MTA-STS (учитывает `MX=0`: для non-mail доменов ожидает park policy `v=spf1 -all` + `DMARC p=reject`, не штрафует за отсутствие MTA-STS) |
| **Cookies & CORS** | 10 | `Secure`, `HttpOnly`, `SameSite`, запрет wildcard+credentials CORS |
| **HTTP/2 & Wire Telemetry** | 10 | Bounded `MAX_CONCURRENT_STREAMS <= 256`, ALPN `h2`, отсутствие Downgrade Sentinel / Dual-Stack Drift |
| **Web Hygiene & Disclosure** | 10 | RFC 9116 `security.txt`, отсутствие утечек в `robots.txt` (единый чек без дублирования), баннер-гигиена |
| **Transport Redirects** | 5 | `HTTP:80 -> HTTPS:443` 301/308 redirect, canonical host |

### 5.2. Пороги оценок и контракт Finding

* Градации: `A+ >= 95`, `A >= 90`, `A- >= 85`, `B+ >= 80`, `B >= 75`, `B- >= 70`, `C+ >= 65`, `C >= 60`, `C- >= 55`, `D >= 40`, `F < 40`.
* Фиксированный порядок проверок (`FINDINGS_ORDER` tuple), никаких недетерминированных обходов словарей.
* **Схема Finding:**

```json
{
  "id": "dns-dmarc-missing",
  "category": "dns",
  "status": "FAIL",
  "severity": "medium",
  "delta": -5,
  "confidence": "HIGH",
  "title": "Missing DMARC record",
  "evidence": "No TXT record at _dmarc.example.com (MX=3)",
  "standards": ["RFC 7489", "OWASP ASVS 14.4"],
  "mitre_attack": ["T1566.002"],
  "patch_key": "dns_dmarc"
}
```

* **What-If Patch ROI:** симулятор на фронтенде пересчитывает оценку по тем же `delta` и category-caps, что и `scorer.py`, исключая расхождение чисел.

---

## 6. CISA KEV & CVE Threat Intelligence (`cve.py`)

* **Разделение таблиц БД:**
  * `cisa_kev_catalog` - полное официальное зеркало `known_exploited_vulnerabilities.json` (ежедневный синк через systemd-timer с `ETag`/`If-Modified-Since` и атомарной заменой транзакцией; graceful fallback на кэш при недоступности CISA).
  * `web_cve_rules` - локальный curated JSON (`scopescan/data/cve_rules.json`) с правилами пассивного фингерпринтинга (Nginx, Apache, OpenResty, Caddy, IIS, Cloudflare, FastAPI, Express, Go, OpenSSL) и связкой `cve_id -> cisa_kev_catalog`.
* **Anti-False-Positive Confidence Tiers:**
  * `CONFIRMED`: точная уязвимая версия без дистрибутивного бэкпорта или подтвержденный поведенческий маркер.
  * `LIKELY`: уязвимая ветка, бэкпорт не обнаружен.
  * `POTENTIAL`: уязвимая upstream-версия, но в баннере виден дистрибутив с активными security backports (`Ubuntu`, `Debian`, `RHEL`, `Alma`, `Rocky`). Запрещено ставить `90%+ Fit` на `Apache/2.4.52 (Ubuntu)` без пометки о backport.
* **Артефакты детекции:** генерация `Sigma YAML`, `Suricata`, `Cloudflare WAF`, `ModSecurity`, `SOC Log-Hunt`. Синтаксис всех шаблонов валидируется в CI (PyYAML разрешен только в dev-тестах, не в runtime).

---

## 7. Контекстный Hardening Patch Kit (`patches.py`)

10 стеков: **Nginx/OpenResty**, **Caddy**, **Apache httpd**, **Cloudflare**, **FastAPI**, **Express.js**, **Go `net/http`**, **DNS Zone**, **Systemd/Docker**, **GitHub CI Gate (SARIF 2.1.0)**.

* **Контекстность (Diff-First):** генератор принимает `findings` конкретного домена.
  * Если HSTS и строгий hash-locked CSP уже применены, патч помечает эти секции как `# [ALREADY APPLIED - VERIFIED]` и **выводит наверх реальные фиксы** (например, `Always Use HTTPS = ON` или недостающие `DMARC`/`CAA`), не предлагая перезаписать рабочий CSP более слабым `Report-Only`.
* В шапке каждого конфига: `# Generated by ScopeScan v<ver> for <domain> (<timestamp>)`.
* **CI-валидация конфигов:** dev-джоба прогоняет сгенерированные сниппеты через `nginx -t`, `apachectl -t`, `caddy validate`, и валидирует SARIF 2.1.0 против официальной схемы GitHub Code Scanning.

---

## 8. API v1 Contract & SSE Streaming (`server.py`)

Единый формат ошибок: `{"error": {"code": "rate_limited", "message": "...", "req_id": "<ulid>"}}`.

| Метод | Путь | Назначение | Rate Limit |
| --- | --- | --- | --- |
| `POST` | `/api/v1/audit` | Пассивный аудит (JSON) | `20/min/IP`, `200/h/IP` |
| `GET` | `/api/v1/audit/stream?domain=...` | SSE-стриминг фаз (`dns`, `http`, `tls`, `wire`, `done`) | `20/min/IP` |
| `GET` | `/api/v1/audit/<id>` | Получение кэшированного пассивного отчета | `60/min/IP` |
| `POST` | `/api/v1/verify/start` | Выдача 32-hex nonce верификации | `5/24h/IP` |
| `POST` | `/api/v1/verify/complete` | Проверка DNS TXT / `.well-known` | `10/h/IP` |
| `POST` | `/api/v1/deep-audit` | Verified Level 2 Deep Audit | `10/h/verified-domain` |
| `GET` | `/r/<token>` | Публичный 128-bit permalink (HTML, passive only) | `120/min/IP` |
| `GET` | `/badge/<domain>.svg` | SVG-бейдж статуса | `240/min/IP` |
| `POST` | `/api/v1/abuse` | Отправка abuse/opt-out заявки | `3/h/IP` |
| `GET` | `/healthz` | Liveness/DB check (200 OK) | без лимита (internal) |
| `POST` | `/api/v1/cves/sync` | **Только `--mode local`** (403 в SaaS) | `1/h` |
| `GET` | `/metrics` | Prometheus text/plain (**только `--mode local`**) | - |

* В `--mode saas` маршруты `/api/reports`, `/api/scope/add`, `/api/v1/cves/sync`, `/metrics` обязаны возвращать `403 Forbidden`.

---

## 9. SQLite WAL Production Schema (`db.py`)

Обязательные PRAGMA при открытии каждого thread-local соединения:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -16000;
PRAGMA mmap_size = 67108864;
```

```sql
CREATE TABLE audits (
  id TEXT PRIMARY KEY,              -- ULID
  target TEXT NOT NULL,
  domain_root TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('passive', 'deep')),
  score INTEGER,
  grade TEXT,
  features_json TEXT,               -- sanitized, <= 64 KB
  findings_json TEXT,
  wire_json TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE permalinks (
  token_hash TEXT PRIMARY KEY,      -- sha256(token)
  audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE verify_nonces (
  nonce_hash TEXT PRIMARY KEY,      -- sha256(nonce)
  domain TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE rate_limits (
  key TEXT PRIMARY KEY,             -- "audit:min:<ip>" | "target:hr:<domain>"
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

CREATE TABLE cisa_kev_catalog (
  cve_id TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  synced_at INTEGER NOT NULL
);

CREATE INDEX idx_audits_domain_time ON audits(domain_root, created_at DESC);
CREATE INDEX idx_audits_expires ON audits(expires_at);
CREATE INDEX idx_permalinks_expires ON permalinks(expires_at);
CREATE INDEX idx_ratelimits_window ON rate_limits(window_start);
```

* Запись лимитов только через атомарный `INSERT ... ON CONFLICT DO UPDATE` (никаких `SELECT FOR UPDATE`).
* Фоновый обслуживающий поток (раз в 6 часов): удаление истекших `audits`/`permalinks`/`rate_limits`/`verify_nonces` + `PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;`.
* Явное закрытие всех соединений при `SIGTERM`/`SIGINT`.

---

## 10. Производительность и конкурентность

### 10.1. Бюджеты

* Passive audit: `p50 <= 1.2s`, `p95 <= 3.5s`, **hard deadline `8.0s`** (graceful partial result).
* TLS/Wire probe: `<= 1.5s`; HTTP headers probe: `<= 1.5s`; DNS lookup: `<= 800ms`.
* HTML (gzip): `<= 80 KB`; JS (gzip): `<= 120 KB`.

### 10.2. Архитектура параллелизма

* **Bounded HTTP Server:** заменить неограниченный спавн потоков `ThreadingHTTPServer` на ограниченный пул воркеров (`max_workers=32`, очередь с быстрым `503 Service Unavailable` при переполнении - защита от thread exhaustion).
* **Singleflight (`singleflight.py`):** N одновременных сканов одного `target` делят 1 реальный набор сетевых проб; остальные ждут `threading.Event`. Кнопка `Fresh Re-Scan` (`?fresh=1`) обходит 5-минутный кэш, но защищена per-domain cooldown (30 сек).
* **Per-Scan DAG (`ThreadPoolExecutor(max_workers=6)`):**
  1. Последовательно: валидация + `resolve_and_pin()`.
  2. Параллельно (6 задач): HTTPS/Headers, HTTP:80 Redirect, Raw TLS+H2+`TCP_INFO`, Raw QUIC/UDP (если есть `h3`/`HTTPS` RR), DNS records, `robots.txt`+`security.txt`.
* Поддержка `gzip` по `Accept-Encoding` + `ETag` / `Cache-Control: public, max-age=86400, immutable` для версионированных ассетов.

---

## 11. Frontend SPA, сборка и Browser Labs

* **Zero Framework:** Vanilla ES2022 JS + чистый CSS, 100% same-origin (никаких внешних CDN/шрифтов).
* **Zero-Dep Build Pipeline (`scripts/build_assets.py`):**
  * Собирает исходники из `web/src/` в итоговый бандл/HTML;
  * Автоматически вычисляет SHA-256 для CSP;
  * **Падает с ошибкой**, если находит `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval(`, `new Function`, `style="..."` или inline `on*="..."`.
* **Интерактивность и полировка:**
  * Интерактивный `Raw TLS ServerHello Hex Dump`: клик по полю (`0x0033 key_share`, `cipher_suite`, `JA4S`) подсвечивает соответствующие байты в дампе через `spans`.
  * Чистая `@media print` таблица стилей для экспорта в PDF (светлая тема, `break-inside: avoid` на карточках).
  * WCAG AA контраст (`>= 4.5`), клавиатурная навигация (`/` фокус в поиск), `prefers-reduced-motion`.
  * CSRF-защита для мутирующих запросов с форм (`double-submit cookie`, `SameSite=Lax` + проверка `Origin`/`Referer`).
* **ASLR & KASLR Labs (`/labs/aslr/`, `/labs/kaslr/`):**
  * 100% client-side, BigInt-вычисления без `eval`/`new Function`.
  * Решения проверяются по хэшу; подсказка/раскрытие решения недоступно до `fail_count >= 3`.
  * Прогресс синхронизируется через `localStorage` и same-origin API.

---

## 12. Наблюдаемость и санитизация данных

* Логи: JSON-lines в `stderr`: `{"ts", "level", "req_id", "event", "target_hash", "duration_ms", "status"}`.
* `req_id` (ULID) генерируется на входе и возвращается клиенту в `X-Request-Id`.
* **`sanitize_evidence()`:** обязательна для всех сырых строк перед сохранением и отдачей:
  * вырезать значения `Set-Cookie` (оставить только имя флага и атрибуты `Secure`/`HttpOnly`/`SameSite`);
  * удалить `Authorization`, `Cookie`, `Proxy-Authorization`;
  * редактировать query-параметры `token=`, `key=`, `sig=`, `secret=`;
  * усечь каждую evidence-строку до `512 bytes`, plain text only.

---

## 13. Деплой и изоляция рантайма

### 13.1. Docker (`Dockerfile`, `docker-compose.prod.yml`)

* Multi-stage build на `python:3.11-slim`, запуск от непривилегированного `USER 1000:1000`.
* `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `tmpfs: /tmp`.
* Монтируется только `/var/lib/scopescan`. `HEALTHCHECK` -> `GET /healthz`.

### 13.2. Systemd (Bare-metal)

```ini
[Service]
User=scopescan
Group=scopescan
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/scopescan
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native
MemoryDenyWriteExecute=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
# Target: systemd-analyze security scopescan.service <= 1.2 OK
```

### 13.3. Nginx Reverse Proxy (`deploy/nginx`)

* `limit_req_zone $binary_remote_addr zone=api:10m rate=20r/m;` + `limit_conn`.
* `limit_except GET HEAD POST { deny all; }` (остальные методы -> `405`).
* `client_max_body_size 64k; proxy_read_timeout 15s;`.
* Port 80 -> `return 301 https://$host$request_uri;`.
* TLS 1.3 + Post-Quantum curves (`ssl_conf_command Curves X25519MLKEM768:X25519:P-256;`).
* Дублирование security-заголовков с флагом `always`.

---

## 14. Тестирование, CI Gates и Definition of Done

### Обязательные тестовые наборы

| Файл | Покрытие |
| --- | --- |
| `tests/test_ssrf.py` | 20+ закрытых IPv4/IPv6 диапазонов, `::ffff:127.0.0.1`, decimal/octal IP, DNS rebinding, 302-редирект на `169.254.169.254`, `.gov/.mil`, `optout.txt` по домену и IP |
| `tests/test_xss_sanitization.py` | Враждебный мок-сервер с `<img onerror=...>` в `Server`, `Set-Cookie`, `robots.txt`, SAN; проверка `sanitize_evidence()` |
| `tests/test_wire_tls.py` | Эталонные `ServerHello` (TLS1.3/1.2/GREASE/ML-KEM/Downgrade Sentinel), JA4S, truncated/overflow fuzzing |
| `tests/test_wire_h2.py` | `SETTINGS` фрейм, `MAX_CONCURRENT_STREAMS`, malformed/truncated |
| `tests/test_wire_quic.py` | Парсер QUIC Version Negotiation + `HTTPS` RR / ECH |
| `tests/test_wire_tcpinfo.py` | Linux 104B+ buffer parsing + macOS/BSD clean degradation |
| `tests/test_scoring_determinism.py` | 1000x fuzz, отсутствие противоречий (`robots.txt`), равенство бэкенд-скора и What-If ROI |
| `tests/test_deep_soft404.py` | 3-Canary SimHash на SPA-моке (0 FP) + реальные `/.git/HEAD` / `/.env` (100% TP) |
| `tests/test_csp_integrity.py` | Совпадение SHA-256 HTML <-> `server.py`, отсутствие `unsafe-inline` и `innerHTML` |
| `tests/test_permalink.py` | Отсутствие Level 2 данных, хранение `sha256`, TTL 404 |
| `tests/test_ratelimit_singleflight.py` | 429 + `Retry-After`, 50 параллельных запросов к 1 цели -> ровно 1 upstream-запрос |
| `tests/test_patches_syntax.py` | Валидация Nginx/Apache/Caddy/Sigma/SARIF 2.1.0 |
| `stress_test.py` | Прогон с `-W error::ResourceWarning`: 0 утечек сокетов/БД, 0 ошибок 5xx, контроль RSS |

### CI Pipeline (`.github/workflows/ci.yml`)

1. `lint`: `ruff check` + `ruff format --check` + `mypy --strict` + `bandit -ll` + `check_stdlib_only.py`.
2. `test`: `python3 -W error::ResourceWarning -m unittest discover -s tests -v` (Python 3.11 & 3.12).
3. `csp-ui`: `scripts/verify_csp.py` + `scripts/verify_frontend_safety.py`.
4. `configs`: валидация генерируемых конфигов и SARIF-схемы.
5. `self-audit`: обязательный аудит локально поднятого портала - **блокер мержа, если score < 95 (`A+`)**.

---

## 15. Стиль кода, запрещенные антипаттерны и протокол Self-Review

### Стиль кода

* Python 3.11+, `from __future__ import annotations`, строгие type hints на всех публичных функциях (`mypy --strict`), длина строки `<= 100`.
* Комментарии объясняют **почему** и ссылаются на конкретные RFC/CVE/IANA-таблицы.
* Запрещены: `assert` в production-коде, голый `except Exception: pass`, `time.sleep` в request handler, `subprocess(..., shell=True)`, `os.system`, `ssl.wrap_socket`.

### Запрещенные антипаттерны (FORBIDDEN = немедленный reject PR)

| Антипаттерн | Нарушаемый инвариант / риск |
| --- | --- |
| Любой внешний pip-пакет в runtime (`requests`, `httpx`, `pyyaml`, `cryptography`) | I1 (Zero core deps) |
| `innerHTML` / `insertAdjacentHTML` / `onclick=` / `style="..."` | I3, I6 (XSS & Strict CSP) |
| `'unsafe-inline'` или `style-src-attr 'unsafe-inline'` в CSP | I6 |
| `ssl.wrap_socket` вместо `SSLContext.wrap_socket` | Поломка на Python 3.12+ |
| `resp.read()` без лимита байт или распаковка `gzip` без буферного лимита | I10 (OOM / Zip-bomb DoS) |
| Хранение raw token/nonce в SQLite | I8 (Компрометация при дампе БД) |
| Публикация Level 2 на `/r/<token>` | I4 (Утечка активных находок) |
| Доверие `X-Forwarded-For` без `TRUSTED_PROXY=1` + CIDR allowlist | Обход rate limiting |
| `SELECT ... FOR UPDATE` в SQLite | Ошибка/блокировка БД |
| `random`/`time` внутри `scorer.py` | I5 (Недетерминизм) |
| Unit-тесты, ходящие в живой интернет | I12 (Flaky CI) |

### Обязательный Self-Review чек-лист для каждой AI-модели

Перед тем как выдать финальный патч, модель **обязана** приложить заполненный отчет по 12 пунктам:

1. Какие инварианты (`I1-I12`) затронуты и как доказано их сохранение?
2. Проходят ли все новые сетевые вызовы через `net.resolve_and_pin` с byte/time лимитами?
3. Менялся ли HTML/CSS/JS? Прогнаны ли `build_assets.py`, `verify_csp.py` и проверка на ноль `innerHTML`/`style=`?
4. Изменился ли `scorer.py`? Подтверждены ли детерминизм (1000x fuzz) и синхронность What-If ROI?
5. Есть ли новые поля в логах или БД? Проходят ли они `sanitize_evidence()` (ноль PII/секретов)?
6. Закрыты ли новые эндпоинты SQLite rate limit и проверкой `--mode saas`?
7. Подтверждено ли отсутствие новых runtime-зависимостей (`check_stdlib_only.py`)?
8. Обновлены ли `openapi.yaml`, схема SQLite и `CHANGELOG.md` без поломки API v1?
9. Написаны ли оффлайн-тесты до/вместе с кодом (включая негативные/adversarial кейсы)?
10. Пройден ли прогон `python3 -W error::ResourceWarning` без утечек сокетов и БД?
11. Подтвержден ли локальный `self-audit >= A+ (95+)`?
12. Не ухудшился ли `systemd-analyze security` (`<= 1.2 OK`)?

### Порядок работы агента над задачей (Execution Loop)

```text
1. Прочитать разделы 0, 1 и 15 (P0-блокеры, инварианты I1-I12, запреты).
2. Определить слой и затронутые модули по DAG (раздел 3), не нарушая границы.
3. Написать воспроизводящий / adversarial тест ПЕРЕД правкой кода.
4. Реализовать патч строго в рамках контрактов (разделы 2, 4, 5, 8, 9).
5. Прогнать: ruff, mypy --strict, check_stdlib_only.py, verify_csp.py, unittest -W error::ResourceWarning.
6. Проверить self-audit (>= 95 / A+) и заполнить 12 пунктов Self-Review в ответе.
```
