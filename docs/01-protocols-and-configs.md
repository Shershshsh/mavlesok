# 01. Протоколы, парсеры URL и генерация конфигураций ядер

Документ описывает точную спецификацию разбора профилей и генерации JSON-конфигураций из `vlessok` **v1.2.9** (коммит `0480c1a`) с указанием отличий для macOS (`mavlessok`).

---

## 1. Комплектные ядра и версии

Оба ядра работают в нативном TUN-режиме **без прослойки** (трафик не пересылается из одного ядра в другое; так было только в устаревшем v1.2.0, начиная с v1.2.1 оба ядра самостоятельны):

| Компонент | Версия | Обязательные требования | Назначение |
| --- | --- | --- | --- |
| `sing-box` | **1.13.21** | В выводе `sing-box version` должны присутствовать теги `with_quic` и `with_clash_api` | VLESS (`ws`, `tcp`/`raw`/`grpc` без Reality), Hysteria 1, Hysteria 2, а также валидация и декомпиляция `.srs` |
| `xray` | **26.11.9** | Официальный релиз XTLS/Xray-core | VLESS Reality (`tcp`/`raw`/`grpc`/без `type`) и VLESS XHTTP/SplitHTTP (с любым допустимым `security`) |
| `geosite.dat`, `geoip.dat` | **26.11.9** | Извлекаются из того же официального архива Xray-core, лежат **рядом** с бинарником `xray` | Нативная Geo-маршрутизация в Xray (`geosite:*`, `geoip:*`) |

> **Критично для macOS:** на Windows рядом с обоими бинарниками требовался `wintun.dll`. На macOS `wintun.dll` **не используется и не проверяется** — оба ядра работают через системный `utun<N>` ядра Darwin.

---

## 2. Матрица выбора ядра

Поддерживаемые URL-схемы: `vless://`, `hy2://`, `hysteria2://`, `hysteria://`. Любая другая схема должна немедленно отклоняться с ошибкой.

Для `vless://` действуют строгие белые списки параметров (неизвестные значения отклоняются на этапе импорта, не откладываясь до подключения):

- **`security`** (по умолчанию `"none"`, если отсутствует или пустой, приводится к lowercase): строго `"none" | "tls" | "reality"`.
- **`type`** (по умолчанию `""`, приводится к lowercase): строго `"" | "tcp" | "raw" | "grpc" | "ws" | "xhttp" | "splithttp"`.
- Если `security == "reality"`, обязателен непустой ключ `pbk` (или `password` как fallback для sing-box; в Xray проверяется `pbk` и `password` на этапе выбора ядра, а в `build_xray_vless_outbound` — непустой `pbk`).

Таблица маршрутизации по ядрам:

| Схема / Параметры | Выбранное ядро | Примечание |
| --- | --- | --- |
| `vless://` с `type=xhttp` или `type=splithttp` (любой валидный `security`) | **Xray** | Поддерживается `extra` JSON, `mode`, `path`, `host` |
| `vless://` с `security=reality` и `type` в `["", "tcp", "raw", "grpc"]` | **Xray** | Для `""`/`tcp`/`raw` передаётся `flow`; для `grpc` `flow` **опускается** |
| `vless://` с `type=ws` (включая `security=reality`) | **sing-box** | WebSocket + optional `Host` header |
| `vless://` с `type` в `["", "tcp", "raw", "grpc"]` и `security` в `["none", "tls"]` | **sing-box** | Нативный VLESS в sing-box |
| `hy2://`, `hysteria2://` | **sing-box** | Поддерживает port hopping и `obfs=salamander` |
| `hysteria://` | **sing-box** | Hysteria v1 (`auth_str`, `up_mbps`/`down_mbps`) |

---

## 3. Общие правила разбора URL и валидации

### 3.1. Процентное декодирование (`percent_decode`)
Для учётных данных Hysteria (`username` / `password`) выполняется строгое декодирование `%XX`:
- После `%` обязательны ровно два шестнадцатеричных ASCII-символа; иначе — ошибка импорта.
- Итоговый байтовый массив должен быть валидным UTF-8; иначе — ошибка импорта.

### 3.2. Валидация UUID (для `vless://`)
`username` в URL должен быть строгим UUID длиной **36 символов**:
- Дефисы `-` находятся строго на индексах `8, 13, 18, 23`.
- Все остальные 32 символа — ASCII hex (`0-9`, `a-f`, `A-F`).

### 3.3. Классификация адреса сервера (`server_cidr_info`)
- С хоста снимаются квадратные скобки `[` и `]` (для IPv6).
- Выполняется попытка парсинга строки как IP-адреса (`IPv4` или `IPv6`):
  - IPv4 → `is_ip = true`, `server_cidr = "<ipv4>/32"`.
  - IPv6 → `is_ip = true`, `server_cidr = "<ipv6>/128"`.
  - Не парсится как IP → `is_ip = false`, `server_cidr = ""`.
- **Важно:** домены, начинающиеся с цифры (например, `1vpn.example.com`), **не** должны ошибочно считаться IP-адресом.

### 3.4. Определение локального/приватного сервера (`is_private_or_loopback`)
Возвращает `true`, если:
- `host` равен `"localhost"` (без учёта регистра);
- IPv4 является loopback (`127.0.0.0/8`), private (`10/8`, `172.16/12`, `192.168/16`) или link-local (`169.254/16`);
- IPv6 является loopback (`::1`) или ULA (`fc00::/7`, т.е. `(segments[0] & 0xfe00) == 0xfc00`).

### 3.5. Валидация портов и Hysteria 2 Port Hopping
- Порт `0` всегда запрещён.
- Для `vless://` порт в URL **обязателен** (`1..65535`).
- Для `hy2://`, `hysteria2://`, `hysteria://` порт по умолчанию, если не указан — **`443`**.
- **Port Hopping в `hy2://` / `hysteria2://`** (`normalize_port_hopping_url` + `parse_port_ranges`):
  - Диапазоны могут приходить либо в authority URL: `hy2://pass@1.2.3.4:20000-30000?...` или `hy2://pass@1.2.3.4:443,20000-30000?...`, либо в query `?mport=...` / `?ports=...`.
  - Перед стандартным `Url::parse` authority с `-` или `,` в портовой части нормализуется к первому порту, а распарсенный список диапазонов сохраняется.
  - Разбор спецификации портов (через `,`): каждый элемент может быть одиночным портом `P` или диапазоном `start-end` / `start:end`. Оба числа должны быть `1..65535`, и `end >= start`. Пустые элементы (например, завершающая запятая `443,`), `0`, `65536` или `6000-5000` **отклоняются**.
  - Формат вывода в конфиге sing-box: массив строк `"start:end"` (одиночный порт `443` превращается в `"443:443"`).
  - Если итоговый массив диапазонов непустой, в outbound Hysteria 2 **удаляется** поле `server_port` и добавляется `server_ports: ["...", ...]`.

---

## 4. Детальная генерация Outbound для каждого протокола

### 4.1. Xray VLESS Outbound (`build_xray_vless_outbound`)
Общая структура outbound:
```json
{
  "tag": "proxy",
  "protocol": "vless",
  "settings": {
    "vnext": [
      {
        "address": "<server>",
        "port": 443,
        "users": [
          {
            "id": "<uuid>",
            "encryption": "<params.encryption или 'none'>"
          }
        ]
      }
    ]
  },
  "streamSettings": { ... }
}
```

Правила для полей:
1. **`flow`**: добавляется в `users[0].flow` **только** если `type` ∈ `["", "tcp", "raw"]` и параметр `flow` непустой. Для `grpc`, `xhttp`, `splithttp` поле `flow` **не добавляется** (даже если присутствует в URL).
2. **`sockopt`**: если `!is_ip` (сервер задан доменом), добавляется `streamSettings.sockopt = { "domainStrategy": "UseIPv4" }`.
3. **Транспорт (`streamSettings`)**:
   - **`xhttp` / `splithttp`**:
     - Если `security == "none"` и `!is_private_or_loopback(server)` → ошибка (в Xray XHTTP без TLS/Reality для публичных адресов запрещён).
     - `network: "xhttp"`, `security: <security>`, `xhttpSettings`:
       - `path`: `params.path` или `"/"`
       - `host`: `params.host` или `sni`
       - `mode`: `params.mode` или `"auto"`
       - `extra`: если задан непустой `params.extra`, парсится как JSON; обязан быть JSON-объектом (`{...}`), иначе ошибка импорта; записывается в `xhttpSettings.extra`.
   - **`grpc`**:
     - `network: "grpc"`, `security: <security>`, `grpcSettings`:
       - `serviceName`: непустой `params.serviceName`, иначе непустой `params.path`, иначе `""`.
       - `multiMode`: `true` (только если `params.mode` без учёта регистра равен `"multi"`).
       - `authority`: строка, если `params.authority` непустой.
   - **`""` / `tcp` / `raw`**:
     - `network: "tcp"`, `security: <security>`.
4. **Безопасность (`streamSettings`)**:
   - **`security == "reality"`**:
     - `pbk` обязателен (после `trim()`).
     - `realitySettings`:
       - `show`: `false`
       - `publicKey`: `pbk`
       - `shortId`: `params.sid` (trimmed, может быть `""`)
       - `serverName`: `sni`
       - `fingerprint`: `params.fp` (если пусто/нет — `"chrome"`)
       - `spiderX`: `params.spx` (добавляется, только если непустой)
       - `mldsa65Verify`: `params.pqv` (добавляется, только если `pqv.trim()` непустой)
   - **`security == "tls"`**:
     - `insecure`: `true`, если `insecure` или `allowInsecure` равен `"1"` или `"true"` (case-insensitive).
     - `pin`: `params.pcs` или `params.pinSHA256` (если непустой).
     - **Важно (Xray 26+):** если `insecure == true` и `pin` отсутствует → **ошибка** (`Xray 26+ больше не поддерживает insecure=1 для TLS. Укажите pcs=<SHA256 сертификата в hex> или используйте валидный сертификат.`).
     - `tlsSettings`: `serverName: sni`, `fingerprint: fp`, опционально `pinnedPeerCertSha256: pin`, опционально `alpn` (массив строк, разбитый по `,` с `trim()` и фильтрацией пустых).

### 4.2. sing-box VLESS Outbound (`parse_vless`)
```json
{
  "type": "vless",
  "tag": "proxy",
  "server": "<server>",
  "server_port": 443,
  "uuid": "<uuid>",
  "tls": { ... }
}
```
- Если `security == "none"`: `"tls": { "enabled": false }`.
- Иначе (`tls` или `reality`):
  - `enabled: true`, `server_name: sni`, `utls: { "enabled": true, "fingerprint": fp }` (`fp` по умолчанию `"chrome"`).
  - Если `security == "reality"`: `tls.reality = { "enabled": true, "public_key": pbk||password, "short_id": sid }`.
  - Если `security == "tls"` и `insecure == true` (`insecure` / `allowInsecure`): `tls.insecure = true`.
  - Опционально `tls.alpn = [...]`.
- Опционально `flow` (если непустой).
- Транспорт:
  - `type == "ws"`: `transport: { "type": "ws", "path": path || "/", "headers": { "Host": host } }` (`headers` только если `host` непустой).
  - `type == "grpc"`: `transport: { "type": "grpc", "service_name": serviceName || path || "" }`.
- Если `!is_ip` (добавляется в `build_singbox_config`): `outbound["domain_resolver"] = "local-dns"`.

### 4.3. sing-box Hysteria 2 Outbound (`parse_hysteria2`)
- **Аутентификация (`password`)**:
  - `username = percent_decode(parsed.username)`.
  - Если в URL есть `parsed.password` → `password = "<username>:<percent_decode(password)>"` (**важно:** сохранять оба компонента для userpass!).
  - Иначе если `!username.is_empty()` → `password = username`.
  - Иначе → `params.password` или `params.auth`; если пусто/отсутствует — ошибка.
- **Отклонение `pinSHA256`**: если среди query-ключей есть `pinSHA256` или `pin_sha256` (без учёта регистра) → **ошибка импорта** (`pinSHA256 закрепляет сертификат, этот формат pin в sing-box 1.13.21 не поддерживается`).
- **`sni`**: `params.sni` || `params.peer` || `server`.
- **`insecure`**: `insecure` || `allowInsecure` (`"1"` / `"true"`).
- **`tls`**: `{ "enabled": true, "server_name": sni, "insecure": insecure }` + опционально `alpn`.
- **`obfs`**: если `params.obfs` непустой → `{ "type": obfs }` + опционально `password` из `obfs-password` / `obfs_password`.
- **Скорости**: опционально `up_mbps` (`upmbps`/`up_mbps`), `down_mbps` (`downmbps`/`down_mbps`) как `u32`.
- **Порты**: `server_port: port` либо `server_ports: [...]` при наличии port hopping.
- Если `!is_ip`: `outbound["domain_resolver"] = "local-dns"`.

### 4.4. sing-box Hysteria 1 Outbound (`parse_hysteria1`)
- `type: "hysteria"`, `tag: "proxy"`, `server`, `server_port` (default `443`).
- `auth_str`: `percent_decode(username)` если непустой, иначе `params.auth` (или `""`).
- `up_mbps`: `upmbps`/`up_mbps` (default `100`), `down_mbps`: `downmbps`/`down_mbps` (default `100`).
- `tls`: `{ "enabled": true, "server_name": sni, "insecure": insecure }` (`sni` из `sni`/`peer`/`server`).
- Опционально `obfs: <string>`, если непустой.
- Если `!is_ip`: `outbound["domain_resolver"] = "local-dns"`.

---

## 5. Полные JSON-шаблоны конфигов (с учётом runtime-параметров сессии)

В `vlessok` генератор строит базовый JSON (`config.rs`), а менеджер сессии (`singbox.rs` / `xray.rs`) перед запуском процесса подставляет динамические параметры:
- `tun_name` (на Windows `"vlessok-tun"`, **на macOS — `"utun<N>"`**, например `"utun9"` или свободный номер)
- `tun_mtu` (`1280..1420`, по умолчанию `1400`)
- `dns_port` (эфемерный свободный UDP-порт на `127.0.0.1` для активной `DnsProbe`)
- `probe_domain` (по умолчанию `"example.com"`, переопределяется переменной окружения)
- для sing-box: `controller` (`127.0.0.1:<ephemeral_port>`) и `secret` (64 hex-символа от 32 случайных криптостойких байт).

### 5.1. Полный конфиг sing-box 1.13.21

> **Критично по совместимости sing-box 1.13.21:**
> - В `experimental.cache_file` использовать **`"store_rdrc": true`**, а **не** `store_dns` (на `store_dns` sing-box 1.13.x падает с `unknown field "store_dns"`).
> - Обязателен `route.default_domain_resolver = "local-dns"` и `domain_resolver: "local-dns"` на `direct` и доменных `proxy`-outbound.
> - В `dns.rules` и `route.rules` имена процессов ядер для macOS должны быть без `.exe`: `["sing-box", "xray"]` (или точные имена исполняемых файлов).

```json
{
  "log": {
    "disabled": false,
    "level": "info",
    "timestamp": true
  },
  "experimental": {
    "cache_file": {
      "enabled": true,
      "path": "<app_data_dir>/cache.db",
      "store_rdrc": true
    },
    "clash_api": {
      "default_mode": "rule",
      "external_controller": "127.0.0.1:<clash_port>",
      "secret": "<64-hex-secret>"
    }
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "utun<N>",
      "address": ["172.28.240.1/30"],
      "auto_route": true,
      "strict_route": true,
      "stack": "system",
      "endpoint_independent_nat": false,
      "mtu": 1400,
      "route_exclude_address": ["<server_cidr, если сервер — IP>"]
    },
    {
      "type": "direct",
      "tag": "session-dns",
      "listen": "127.0.0.1",
      "listen_port": 0,
      "network": "udp"
    }
  ],
  "outbounds": [
    "<proxy_outbound>",
    {
      "type": "direct",
      "tag": "direct",
      "domain_resolver": "local-dns"
    }
  ],
  "dns": {
    "servers": [
      {
        "type": "https",
        "tag": "remote-dns",
        "server": "1.1.1.1",
        "domain_resolver": "local-dns",
        "detour": "proxy"
      },
      {
        "type": "udp",
        "tag": "local-dns",
        "server": "1.1.1.1",
        "detour": "direct"
      }
    ],
    "rules": [
      { "inbound": "session-dns", "server": "remote-dns", "disable_cache": true },
      { "domain": ["<server_domain, если !is_ip>"], "server": "local-dns" },
      { "process_name": ["sing-box", "xray"], "server": "local-dns" },
      { "domain_suffix": [".local"], "server": "local-dns" }
    ],
    "final": "remote-dns",
    "strategy": "ipv4_only"
  },
  "route": {
    "auto_detect_interface": true,
    "find_process": true,
    "default_domain_resolver": "local-dns",
    "rules": [
      { "inbound": "session-dns", "action": "hijack-dns" },
      "...sniff (в Rule mode: порт 443 -> timeout 500ms, остальные порты -> timeout 100ms; в Global mode: единый sniff 100ms)...",
      { "process_name": ["sing-box", "xray"], "outbound": "direct" },
      { "port": [53], "action": "hijack-dns" },
      "...bypass сервера (ip_cidr или domain) -> direct...",
      { "ip_is_private": true, "outbound": "direct" },
      "...пользовательские процессы + пресет-процессы (только в Rule mode) -> proxy...",
      { "domain_keyword": ["yandex", "metrika", "yastatic"], "outbound": "direct" },
      { "rule_set": ["geosite-category-ads-all"], "action": "reject" },
      { "rule_set": ["outside-pack"], "outbound": "direct" },
      "...пользовательские domain_suffix (только в Rule mode) -> proxy...",
      "...rule_set [inside-pack, geosite-*, geoip-*] (только в Rule mode) -> proxy..."
    ],
    "rule_set": [
      { "tag": "...", "type": "local", "format": "binary|source", "path": "..." }
    ],
    "final": "proxy (в Global) | direct (в Rule)"
  }
}
```

**Зачем нужен `500ms` таймаут сниффера на порту 443 в режиме `Rule`:** браузеры (и тест `waits_for_delayed_https_name_before_routing`) могут прислать TLS `ClientHello` позже `100ms` после TCP-хендшейка. При таймауте `100ms` SNI не успевает прочитаться и соединение ошибочно уходит в `direct` вместо `proxy`. Поэтому для `port: [443]` задаётся `timeout: "500ms"`, а для остальных портов (`port: [443], invert: true`) — `timeout: "100ms"`.

### 5.2. Полный конфиг Xray-core 26.11.9 (включая DNS-fallback из v1.2.9)

> **Важно для Xray 26.11.9:**
> - В `v1.2.9` добавлены резервные DNS-серверы (`dns-probe-fallback`, `dns-local-fallback`, `dns-remote-fallback` на `8.8.8.8`), чтобы обрыв до `1.1.1.1` не ронял DNS целиком.
> - В `routing.rules` правило `"process": ["self/"]` предотвращает петлю самого процесса Xray.
> - `tun-in` на macOS требует `settings.name = "utun<N>"`. Поле `settings.dns` в Xray на macOS **не** меняет системный DNS (в отличие от Windows), поэтому системный DNS на macOS обязан выставлять сам хелпер (см. `05-macos-architecture-blueprint.md`).

```json
{
  "log": {
    "loglevel": "info"
  },
  "inbounds": [
    {
      "tag": "tun-in",
      "protocol": "tun",
      "settings": {
        "name": "utun<N>",
        "desc": "mavlessok Tunnel",
        "mtu": 1400,
        "gateway": ["172.28.240.1/30"],
        "dns": ["172.28.240.2"],
        "autoSystemRoutingTable": ["0.0.0.0/0"],
        "autoOutboundsInterface": "auto"
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "routeOnly": true
      }
    },
    {
      "tag": "session-dns",
      "listen": "127.0.0.1",
      "port": 0,
      "protocol": "dokodemo-door",
      "settings": {
        "address": "1.1.1.1",
        "port": 53,
        "network": "udp"
      }
    }
  ],
  "dns": {
    "queryStrategy": "UseIPv4",
    "servers": [
      {
        "tag": "dns-probe",
        "address": "https://1.1.1.1/dns-query",
        "domains": ["full:<probe_domain>"],
        "disableCache": true,
        "skipFallback": true
      },
      {
        "tag": "dns-probe-fallback",
        "address": "https://8.8.8.8/dns-query",
        "domains": ["full:<probe_domain>"],
        "disableCache": true,
        "skipFallback": true
      },
      {
        "tag": "dns-local",
        "address": "1.1.1.1",
        "domains": ["domain:local", "full:<server_domain_если_не_IP>"],
        "skipFallback": true
      },
      {
        "tag": "dns-local-fallback",
        "address": "8.8.8.8",
        "domains": ["domain:local", "full:<server_domain_если_не_IP>"],
        "skipFallback": true
      },
      {
        "tag": "dns-remote",
        "address": "https://1.1.1.1/dns-query"
      },
      {
        "tag": "dns-remote-fallback",
        "address": "https://8.8.8.8/dns-query"
      }
    ]
  },
  "outbounds": [
    "<proxy_outbound>",
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": { "domainStrategy": "AsIs" }
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    },
    {
      "tag": "dns-out",
      "protocol": "dns"
    }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      { "type": "field", "inboundTag": ["session-dns"], "outboundTag": "dns-out" },
      { "type": "field", "inboundTag": ["dns-probe", "dns-probe-fallback"], "outboundTag": "proxy" },
      { "type": "field", "inboundTag": ["dns-remote", "dns-remote-fallback"], "outboundTag": "proxy" },
      { "type": "field", "inboundTag": ["dns-local", "dns-local-fallback"], "outboundTag": "direct" },
      { "type": "field", "process": ["self/"], "outboundTag": "direct" },
      { "type": "field", "inboundTag": ["tun-in"], "port": "53", "outboundTag": "dns-out" },
      "...bypass сервера (ip или domain) -> direct...",
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128"],
        "outboundTag": "direct"
      },
      "...пользовательские процессы + пресет-процессы (только в Rule mode) -> proxy...",
      { "type": "field", "domain": ["yandex", "metrika", "yastatic"], "outboundTag": "direct" },
      { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" },
      { "type": "field", "domain": ["<domain:... из outside.json>"], "outboundTag": "direct" },
      "...пользовательские domain:... (только в Rule mode) -> proxy...",
      "...domain: [...] из inside.json + geosite:telegram/discord/... (только в Rule mode) -> proxy...",
      "...ip: [geoip:...] (только в Rule mode) -> proxy...",
      { "type": "field", "network": "tcp,udp", "outboundTag": "proxy (Global) | direct (Rule)" }
    ]
  }
}
```

---

## 6. Запуск ядер, сигналы готовности и парсер событий Xray

### 6.1. `sing-box`
- Аргументы запуска: `sing-box run --disable-color -c <temp_config_path>`.
- Валидация конфига в тестах: `sing-box check -c <config_path>`.
- Сигналы парсера stdout/stderr (`observe_line`):
  - **Фатальная ошибка**: строка содержит `"FATAL"` → сохранить первые 500 символов в `fatal`.
  - **Готовность TUN**: строка содержит `" sing-box started ("`, а часть до неё после удаления ANSI `\x1b[0m` заканчивается на `"INFO"`.
  - **Потеря маршрута**: строка содержит `"missing default interface"` → если `route != false`, `route = false`, `route_generation += 1`.
  - **Восстановление/смена маршрута**: строка содержит `"updated default interface"` → `route = true`, `route_generation += 1`.

### 6.2. `xray`
- Аргументы запуска: `xray run -c <temp_config_path>`.
- Валидация конфига в тестах: `xray -test -c <config_path>`.
- Сигналы парсера stdout/stderr (`observe_line`):
  - **Фатальная ошибка**: строка содержит `"Failed to start"` или `"FATAL"` → сохранить первые 500 символов в `fatal`.
  - **Готовность TUN**: строка содержит `"[Warning] core: Xray"` и заканчивается на `" started"`.
  - **Потеря маршрута**: строка содержит `"[tun] failed to update interface"` → если `route != false`, `route = false`, `route_generation += 1`.
  - **Восстановление/смена маршрута**: строка содержит `"[tun] update interface "` → `route = true`, `route_generation += 1`.

### 6.3. Парсер соединений Xray для «Монитора соединений» (`parse_access_event`)
У Xray нет встроенного Clash API; вместо него парсятся access-логи из stdout/stderr и складываются в кольцевой буфер размером **250** записей (формат совместим с Clash API для единого UI):
1. Ищем `" accepted "`, далее `" ["` и закрывающую `"]"` → получаем `dest` (вида `tcp:youtube.com:443` или `udp:[2606:4700:4700::1111]:443`) и `detour`.
2. Учитываются только строки, где `detour` начинается с `"tun-in"`.
3. Извлекаем правило и outbound:
   - `" ==> "` или `" -> "` → `rule = "rule"`, `outbound = right.trim()`
   - `" >> "` → `rule = "default"`, `outbound = right.trim()`
4. Пропускаем, если `outbound` пустой, равен `"dns-out"` или `port == 53`.
5. Разбираем `dest`: `network` до первого `:`, затем `raw_host` и `port` по последнему `:`; снимаем `[` и `]` с IPv6. Если `clean_host` парсится как IP — пишем в `destinationIP`, иначе в `host`.
6. Возвращаем JSON-структуру:
```json
{
  "id": "xray-<counter>",
  "start": "<RFC3339 UTC>",
  "upload": 0,
  "download": 0,
  "chains": ["<outbound>"],
  "rule": "rule | default",
  "metadata": {
    "network": "tcp | udp",
    "host": "...",
    "destinationIP": "...",
    "destinationPort": 443,
    "processPath": ""
  }
}
```
*(В Xray access-логах нет счётчиков байт и пути процесса — UI корректно отображает `0 B` и `"Служба ОС"` / системное событие, а для sing-box всё это приходит из Clash API `GET http://127.0.0.1:<port>/connections` с заголовком `Authorization: Bearer <secret>`.)*
