# План 01: Bootstrap, Core Spikes и `MavlessokCore`

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Инициализировать SwiftPM-проект `mavlessok`, скачать и проверить реальные macOS-бинарники `sing-box 1.13.21` и `xray 26.11.9`, провести обязательные spike-проверки их поведения на Darwin и полностью реализовать тестируемую библиотеку `MavlessokCore` (Tier 1 + Tier 2 тесты).

**Architecture:** Чистая Swift 6 библиотека `MavlessokCore` без привилегий и сетевых мутаций. Объединяет модели данных, строгие парсеры URL (`vless://`, `hy2://`, `hysteria2://`, `hysteria://`), генераторы JSON-конфигураций для `sing-box` и `xray`, движок правил (`RoutingRules`, `RuleSetRegistry`, `RussiaPackManager`, `RuleSetManager`), сборщик/валидатор `DnsProbePacket`, парсеры логов ядер и системных утилит macOS, а также `Codable` протокол IPC.

**Tech Stack:** Swift 6.1 (CLT, без Xcode), Swift Package Manager (`Package.swift`), `Testing` framework (`swift-testing`), `Foundation`, `CryptoKit`, `sing-box 1.13.21`, `xray 26.11.9`.

**Spec:** `README.md`, `docs/01-protocols-and-configs.md`, `docs/02-routing-and-rule-sets.md`, `docs/03-session-lifecycle-and-reliability.md` (разделы 2, 4.1, 5, 6), `docs/05-macos-architecture-blueprint.md` (раздел 5.2, 6.2), `docs/06-testing-and-verification-plan.md` (Уровни 1 и 2).

## Global Constraints

- Целевая платформа: `macOS 14+` (`arm64` / `x86_64`), сборка через `swift build` / `swift test` на Apple Command Line Tools без `xcodebuild` и без `XCTest`.
- Точные версии ядер: `sing-box` **1.13.21** (теги `with_quic`, `with_clash_api` в `sing-box version`) и `xray` **26.11.9** (+ `geosite.dat`, `geoip.dat` рядом с бинарником). `wintun.dll` не используется.
- Поддерживаемые схемы URL строго: `vless://`, `hy2://`, `hysteria2://`, `hysteria://`.
- Для `vless://`: `security` ∈ `{"none", "tls", "reality"}`; `type` ∈ `{"", "tcp", "raw", "grpc", "ws", "xhttp", "splithttp"}`.
- В `sing-box 1.13.21`: обязательно `experimental.cache_file.store_rdrc = true` (никогда `store_dns`), `route.default_domain_resolver = "local-dns"`, `domain_resolver = "local-dns"` на `direct` и доменных `proxy` outbound, таймаут сниффера `500ms` для порта `443` и `100ms` для `port: [443], invert: true` в `Rule`-режиме (`100ms` общий в `Global`).
- В `xray 26.11.9`: 6 DNS-серверов (`dns-probe`, `dns-probe-fallback`, `dns-local`, `dns-local-fallback`, `dns-remote`, `dns-remote-fallback`), запрет `insecure=1` для TLS без `pcs`/`pinSHA256`, запрет `xhttp` с `security=none` для не-локальных адресов, обязательное опускание `flow` для `grpc`/`xhttp`/`splithttp`.
- Диагностический экспорт (`export_diagnostics`): буфер 256 событий, **никогда** не включает URL профилей, серверные IP/домены, сгенерированные конфиги ядер или пути процессов.
- `.srs` кэш в `<app_data_dir>/geo-v1.13/{tag}.srs`, TTL 24 ч, лимит 32 МиБ, таймаут 10 с, обязательная проверка `sing-box rule-set decompile` перед атомарной заменой.

## Review Focus

1. **Экзотические/битые URL**: смешанный регистр схемы (`VLESS://`), пустой/пробельный `pbk`, IPv6 с/без скобок и port hopping (`hy2://u:p@[::1]:443,20000-20100`), битый `%XX`, `extra` не-объект JSON (`extra=[1]`), домены с ведущей цифрой (`1vpn.example.com`).
2. **Конфликты и края маршрутизации / Russia Pack**: пересечение `telegram_combo`/`discord_combo` с ручными `geosite:telegram`/`geosite:category-ads-all` (ровно 1 тег), нормализация `full:https://WWW.YouTube.com:443/x`, фильтр `.ua` (не должен задевать `ua.example.com` или `ukraine.com`), битый `routing.json` → копия в `.bak` и возврат `Default`.
3. **Скрытые требования конфигов ядер**: `store_rdrc: true` в `sing-box`, `server_ports` без `server_port` при port hopping, отказ при `pinSHA256` в `hy2://`, `process_name` без `.exe` в `sing-box`, результат Darwin spike-проверки `"process"` в `xray`.
4. **Битые `.srs`, HTML вместо IP, края Xray access-лога и BSD `ping`**: битый `.srs` не затирает рабочий кэш; HTML `<!DOCTYPE html>` отвергается `parseExternalIP`; access-лог Xray корректно фильтрует `:53` и `dns-out`, разбирает IPv6 `[...]` и операторы `->`/`==>`/`>>`; BSD `ping` `0.412 ms` даёт `1` мс, `Request timeout` даёт `nil`.
5. **Утечка секретов в диагностике и падение на битом NDJSON**: экспорт диагностики гарантированно чист от URL/IP/доменов/путей; декодер `IPCProtocol` возвращает typed error вместо crash на обрезанной/невалидной строке.

---

### Task 0: Распаковка handoff, Git-репозиторий, загрузка ядер и Darwin Spike

**Files:**
- Create: `README.md`, `docs/01..06`, `assets/*` (из `mavlessok-handoff.zip`)
- Create: `.gitignore`
- Create: `scripts/fetch-cores.sh`
- Create: `docs/superpowers/darwin-core-findings.md` (результат spike-проверки)

**Interfaces:**
- Produces: локальные подписанные ad-hoc бинарники в `.cores/sing-box`, `.cores/xray`, `.cores/geosite.dat`, `.cores/geoip.dat` (путь не коммитится в git, доступен тестам через `MAVLESSOK_CORES_DIR` или `.cores/`), зафиксированный вердикт по `"process"` в `xray` на Darwin и формату access-логов `xray`.

- [ ] **Step 1: Распаковать архив спецификации в рабочий каталог и настроить `.gitignore`**
  - Распаковать `/Users/maximbarabash/.gemini/antigravity/brain/75589b30-58f1-4b93-b597-a3f2d2e279cc/.user_uploaded/media_1796933676774_219e4d94.zip` в `/Users/maximbarabash/Documents/mavlessok` (сохранив уже созданные `docs/superpowers/plans/`).
  - Создать `.gitignore` (исключить `.build/`, `.cores/`, `build/`, `*.xcodeproj`, `.DS_Store`, `*.dmg`).
  - Инициализировать git (`git init`) и сделать базовый commit спецификаций и планов.

- [ ] **Step 2: Написать `scripts/fetch-cores.sh`**
  - Определяет `uname -m` (`arm64` → `darwin-arm64` / `Xray-macos-arm64-v8a`, `x86_64` → `darwin-amd64` / `Xray-macos-64`).
  - Скачивает `sing-box` `v1.13.21` и `Xray-core` `v26.11.9` в `.cores/`, извлекает `sing-box`, `xray`, `geosite.dat`, `geoip.dat`, удаляет архивы.
  - Ставит `chmod 755` на бинарники, `644` на `.dat`, прогоняет `codesign --force --sign -` на `sing-box` и `xray`.
  - Проверяет `./.cores/sing-box version` на наличие `1.13.21`, `with_quic`, `with_clash_api` и `./.cores/xray version` на `26.11.9`.

- [ ] **Step 3: Выполнить скрипт и провести обязательный Darwin Spike для `xray` и `sing-box`**
  - Запустить `bash scripts/fetch-cores.sh` и убедиться в exit code `0`.
  - Проверить через `./.cores/xray -test -c <tmp>` раздельно два кейса:
    1. Принимает ли `xray 26.11.9` на Darwin `"process": ["self/"]` и принимает ли пользовательские имена `"process": ["Telegram"]` в `routing.rules` (и есть ли различие между именем бинарника и полным путём).
    2. При запуске минимального non-TUN конфига (`socks` inbound на эфемерном порту + `freedom`, `log.loglevel = "info"` без `"access": "none"`), выводит ли `xray` в stdout строки `" accepted "` для «Монитора соединений» и точную строку готовности `"[Warning] core: Xray ... started"`.
  - Зафиксировать факты в `docs/superpowers/darwin-core-findings.md` (и при необходимости адаптировать шаг в Task 3/UI, если Darwin Xray не поддерживает пользовательские `"process"`).

- [ ] **Step 4: Commit**
  - `git add .gitignore scripts/fetch-cores.sh docs/superpowers/darwin-core-findings.md` и закоммитить.

---

### Task 1: Каркас `Package.swift`, базовые типы, `DiagnosticLog` и `IPCProtocol`

**Files:**
- Create: `Package.swift`
- Create: `Sources/MavlessokCore/Models.swift`
- Create: `Sources/MavlessokCore/DiagnosticLog.swift`
- Create: `Sources/MavlessokCore/IPCProtocol.swift`
- Create: `Tests/MavlessokCoreTests/DiagnosticAndIPCTests.swift`

**Interfaces:**
- Produces:
  - `enum CoreKind: String, Codable, Sendable { case singBox = "sing-box", xray }`
  - `enum RoutingMode: String, Codable, Sendable { case global, rule }`
  - `struct RoutingRules: Codable, Equatable, Sendable` (`routingMode`, `domains`, `geoRules`, `processes`, CodingKeys `routing_mode`, `domains`, `geo_rules`, `processes`)
  - `enum SessionPhase: String, Codable, Sendable` (`disconnected`, `starting`, `ready`, `degraded`, `stopping`, `failed`)
  - `enum SessionStage: String, Codable, Sendable` (`idle`, `configuration`, `optional_rule_sets`, `singbox_tun`, `xray_tun`, `dns_apply`, `verified_dns`, `route_lost`, `dns_probe`, `core_exit`, `cleanup`, `cancelled`, `dns_restore`)
  - `struct SessionStatus: Codable, Equatable, Sendable` (`sessionID`, `revision`, `phase`, `stage`, `detail`)
  - `struct ConnectionSnapshot: Codable, Equatable, Sendable` (`id`, `start`, `upload`, `download`, `chains`, `rule`, `metadata: ConnectionMetadata`)
  - `struct DiagnosticEvent: Codable, Equatable, Sendable` + `final class DiagnosticBuffer: @unchecked Sendable` (или `struct`/`actor` кольцевой буфер на 256 записей с методом `exportJSON(appVersion: String) -> DiagnosticExport`)
  - `enum IPCMessage: Codable, Sendable` (или `IPCRequest` / `IPCResponse` / `IPCEvent` NDJSON envelope с `id: UInt64`, `method`/`type`, `payload`)

- [ ] **Step 1: Write the failing test**
  - В `Tests/MavlessokCoreTests/DiagnosticAndIPCTests.swift` (`import Testing`):
    - `diagnosticBufferCapsAt256AndOmitsSensitiveFields`: добавляет 300 событий, проверяет `events.count == 256`, первое событие — индекс 44, сериализованный JSON не содержит запрещённых полей.
    - `routingRulesDefaultVsLegacyDecode`: `RoutingRules.default` имеет `routingMode == .rule`, `geoRules == ["russia_pack"]`; декодирование `{ "domains": [], "geo_rules": [], "processes": [] }` (без `routing_mode`) даёт `routingMode == .global`.
    - `ipcEnvelopeRoundTripAndMalformedRejection`: round-trip для всех команд (`hello`, `status`, `connect`, `refresh`, `disconnect`, `reset_network`, `connections`, `diagnostics`, `notify_network_change`, `set_debug_logging`) и push-событий (`session_status`, `session_message`); битый JSON возвращает `IPCProtocolError.invalidFrame`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter DiagnosticAndIPCTests` → FAIL (нет `Package.swift` / типов).

- [ ] **Step 3: Implement `Package.swift`, `Models.swift`, `DiagnosticLog.swift`, `IPCProtocol.swift`**
  - В `Package.swift` объявить `MavlessokCore` (с `resources: [.process("Resources")]`), `MavlessokCoreTests`, минимальная платформа `.macOS(.v14)`.
  - Реализовать `DiagnosticBuffer` с санитизацией `DiagnosticEvent` (в типе нет полей для URL/IP/доменов/путей процессов; строго `utc`, `sessionID`, `kind`, `dnsID`, `outbound`, `mode`).
  - Реализовать `IPCEnvelope` NDJSON кодирование/декодирование (одна строка без `\n` внутри JSON + `JSONEncoder` с `.iso8601`).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter DiagnosticAndIPCTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить каркас `Package.swift` и базовые модели.

---

### Task 2: Парсер и валидатор URL профилей (`ProfileParser`)

**Files:**
- Create: `Sources/MavlessokCore/ProfileParser.swift`
- Create: `Tests/MavlessokCoreTests/ProfileParserTests.swift`

**Interfaces:**
- Consumes: `CoreKind`
- Produces:
  - `enum ProfileParseError: Error, LocalizedError, Equatable`
  - `struct ParsedProfile: Equatable, Sendable` (`core: CoreKind`, `scheme: String`, `server: String`, `port: UInt16`, `serverPorts: [String]`, `isIP: Bool`, `serverCIDR: String`, `remark: String`, `protocolSpec: ProtocolSpec`)
  - `enum ProtocolSpec: Equatable, Sendable` (`.vless(...)`, `.hysteria2(...)`, `.hysteria1(...)`)
  - `enum ProfileParser { static func parse(_ rawURL: String) throws -> ParsedProfile; static func extractDisplayHost(_ rawURL: String) -> String?; static func extractRemark(_ rawURL: String) -> String? }`

- [ ] **Step 1: Write the failing tests (все 22 кейса из `docs/06` §1.1 + Review Focus)**
  - Покрыть в `ProfileParserTests.swift`:
    1. `test_valid_vless_url_parses_ok` (Reality TCP + `flow=xtls-rprx-vision` → `.xray`)
    2. `test_vless_xhttp_parses_to_xray_native` (`type=xhttp` + Reality → `.xray`)
    3. `test_vless_xhttp_tls_mode` (`type=xhttp` + TLS + `mode=stream-up`)
    4. `test_vless_splithttp` (`type=splithttp`)
    5. `test_vless_ws_and_grpc` (`ws` TLS и `grpc` TLS → `.singBox`)
    6. `test_ipv6_server_parses` (`[2606:4700:4700::1111]:443` → `isIP == true`, `serverCIDR == "2606:4700:4700::1111/128"`)
    7. `test_vless_reality_without_type_and_without_flow` → `type == ""`, `flow == nil`
    8. `test_vless_grpc_reality_uses_xray` (`mode=multi`, `authority`, `flow=xtls-rprx-vision` в URL → `.xray`, `flow` помечен к пропуску в билдере)
    9. `test_vless_reality_missing_pbk_returns_error` (в т.ч. `pbk=%20%20`)
    10. `test_vless_tls_tcp_stays_singbox_only`
    11. `test_xhttp_insecure_without_pcs_returns_error` (и TLS в Xray `insecure=1` без `pcs`)
    12. `test_xhttp_security_none_public_ip_returns_error` (отказ для `1.2.3.4`, разрешено для `127.0.0.1` и `localhost`)
    13. `test_xhttp_extra_and_alpn` (валидный объект `extra={...}`, отказ для `extra=[1,2]`, парсинг `alpn=h2,http/1.1`)
    14. `test_digit_prefixed_domain_is_not_treated_as_ip` (`1vpn.example.com` → `isIP == false`, `serverCIDR == ""`)
    15. `test_invalid_uuid_returns_error` (длина != 36, дефисы не на `8,13,18,23`, не-hex)
    16. `test_hysteria2_parses_ok` (`obfs=salamander`, `obfs-password`, `upmbps`, `downmbps`)
    17. `test_hy2_short_scheme_parses_ok`
    18. `test_hy2_percent_encoded_and_default_port` (`%20`, `%21`, дефолт `443`)
    19. `test_hy2_preserves_auth_and_rejects_bad_ports` (`de%3Amo:fix%40ture` → `"de:mo:fix@ture"`, отказ `443,0`, `443,`, `65536`, `6000-5000`, `%FF`)
    20. `test_hy2_pin_is_rejected_at_import` (`pinSHA256` и `pin_sha256` в любом регистре)
    21. `test_hy2_port_hopping_authority_and_mport` (`443,20000-30000` → `["443:443", "20000:30000"]`, с IPv6 `[::1]:443,20000-20100`)
    22. `test_hysteria1_parses_ok` (`hysteria://`, `auth_str`, default `100/100`)
    23. Неизвестная схема (`vmess://`), неизвестный `security`/`type` в `vless://`, `port=0` или отсутствие порта в `vless://`, смешанный регистр `VLESS://` + извлечение `#remark`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter ProfileParserTests` → FAIL.

- [ ] **Step 3: Implement `ProfileParser.swift`**
  - Строгий `percentDecode` (ровно 2 ASCII hex после `%`, валидный UTF-8).
  - Ручная `normalizePortHoppingURL` до вызова `URLComponents` / парсера authority, сохраняя IPv6 скобки `[...]`.
  - Классификация IPv4/IPv6 через `inet_pton` (исключая ложное срабатывание на `1vpn.example.com`), `isPrivateOrLoopback` (`localhost`, `127/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `::1`, `fc00::/7`).
  - Точная матрица выбора `CoreKind` по `docs/01` §2.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter ProfileParserTests` → PASS (все кейсы зелёные).

- [ ] **Step 5: Commit**
  - Закоммитить `ProfileParser.swift` и тесты.

---

### Task 3: Генераторы JSON-конфигураций `sing-box` и `xray` + валидация реальными ядрами (Tier 2)

**Files:**
- Create: `Sources/MavlessokCore/ConfigBuilders.swift`
- Create: `Tests/MavlessokCoreTests/ConfigBuilderTests.swift`

**Interfaces:**
- Consumes: `ParsedProfile`, `RoutingRules`, `RuleSetRegistry` (или предразрешённый `RuleSetPlan` с путями `insideJSON`, `outsideJSON`, `srsPaths: [String: String]` и `geosite`/`geoip` списками)
- Produces:
  - `struct CoreRuntimeConfig: Sendable { let tunName: String; let mtu: Int; let sessionDNSPort: UInt16; let probeDomain: String; let cacheDBPath: String; let clashAPIPort: UInt16; let clashSecret: String }`
  - `struct RuleSetAttachments: Sendable` (`insidePath`, `outsidePath`, `compiledSRSPaths: [String: String]`)
  - `enum SingBoxConfigBuilder { static func build(profile: ParsedProfile, rules: RoutingRules, attachments: RuleSetAttachments, runtime: CoreRuntimeConfig) throws -> Data }`
  - `enum XrayConfigBuilder { static func build(profile: ParsedProfile, rules: RoutingRules, insideDomains: [String], outsideDomains: [String], runtime: CoreRuntimeConfig, processRuleSupportedOnDarwin: Bool) throws -> Data }`

- [ ] **Step 1: Write the failing tests (Tier 1 структурные проверки + Tier 2 прогон через `sing-box check` и `xray -test`)**
  - Проверить структуру JSON `sing-box 1.13.21`:
    - `experimental.cache_file.store_rdrc == true`, отсутствие `store_dns`.
    - `route.default_domain_resolver == "local-dns"`, `domain_resolver == "local-dns"` на `direct` и доменном `proxy`.
    - `inbounds[0].interface_name == runtime.tunName` (`utun99`), `mtu == runtime.mtu`, `route_exclude_address` при `isIP == true`.
    - `hy2` с port hopping удаляет `server_port` и ставит `server_ports`.
    - Сниффер в `Rule`: 2 правила (`port: [443]` `timeout: "500ms"`, `port: [443], invert: true` `timeout: "100ms"`); в `Global`: одно правило `timeout: "100ms"`.
    - `process_name` без `.exe` (`["sing-box", "xray"]`, `["Telegram", "Telegram Lite"]`).
    - Дедупликация `route.rule_set` при пересечении пресетов и ручных Geo.
  - Проверить структуру JSON `xray 26.11.9`:
    - Все 6 DNS-серверов (`dns-probe`, `dns-probe-fallback`, `dns-local`, `dns-local-fallback`, `dns-remote`, `dns-remote-fallback`) и правила к ним.
    - `tun-in` `settings.name == runtime.tunName`, `sniffing.routeOnly == true`.
    - `grpc` + `reality`: `flow` опущен, `multiMode`/`authority` выставлены; `xhttp`: `extra` встроен как объект; `mldsa65Verify` при `pqv`.
    - Порядок правил: `session-dns` → `dns-probe*` → `dns-remote*` → `dns-local*` → `self/` (если поддерживается Darwin по результатам Spike) → `:53` → server bypass → private CIDRs → user/preset processes → `yandex/metrika/yastatic` → `ads` → `outside` → user domains → `inside` + `geosite/geoip` → `final`.
  - **Tier 2 тест**: для всех сгенерированных профильных конфигов (`vless` Reality/XHTTP/gRPC/WS/TCP, `hy2` port-hopping, `hysteria1`, `Global` и `Rule`) записать во временные файлы (в `Global` с моковым `inside.json`/`outside.json`) и прогнать `sing-box check -c <tmp>` и `xray -test -c <tmp>` (при наличии `.cores/`), проверяя exit code `0`!

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter ConfigBuilderTests` → FAIL.

- [ ] **Step 3: Implement `ConfigBuilders.swift`**
  - Точная генерация по `docs/01` §4–5 и `docs/02` §3 с учётом вывода Task 0 Darwin Spike.
  - Использовать детерминированную сериализацию JSON (`[.sortedKeys, .withoutEscapingSlashes]` для читаемых и воспроизводимых конфигов).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter ConfigBuilderTests` → PASS (включая `sing-box check` и `xray -test` для всех профилей).

- [ ] **Step 5: Commit**
  - Закоммитить `ConfigBuilders.swift` и тесты.

---

### Task 4: `DomainNormalizer`, `RoutingRulesStore` и `RuleSetRegistry`

**Files:**
- Create: `Sources/MavlessokCore/RoutingRules.swift`
- Create: `Tests/MavlessokCoreTests/RoutingRulesTests.swift`

**Interfaces:**
- Consumes: `RoutingMode`, `RoutingRules`
- Produces:
  - `enum DomainNormalizer { static func normalize(_ input: String) throws -> String }`
  - `enum GeoRuleValidator { static func normalizeAndValidate(_ input: String) throws -> (kind: String, name: String, tag: String) }`
  - `struct RuleSetEntry: Equatable, Sendable { let tag: String; let path: String; let format: String }`
  - `struct RuleSetRegistry { mutating func register(_ entry: RuleSetEntry) throws; var orderedEntries: [RuleSetEntry] }`
  - `enum RuleSetClassification { static func isOptionalTag(_ tag: String) -> Bool }`
  - `enum ProcessRuleValidator { static func normalizeProcess(_ input: String) throws -> String; static func presetProcesses(for geoRule: String) -> [String] }`
  - `final class RoutingRulesStore` (`load(from: URL) -> RoutingRules`, `save(_ rules: RoutingRules, to: URL) throws` — pretty JSON, temp file + `fsync` + backup `.bak` + atomic `rename`)

- [ ] **Step 1: Write the failing tests**
  - Все кейсы `normalize_domain` и невалидных доменов (`docs/02` §2).
  - Валидация `GeoList` (`geosite:*`, `geoip:*`, 1..80, lowercase, отклонение невалидных символов).
  - `RuleSetRegistry`: добавление дубликата с тем же конфигом — idempotent (ровно 1 элемент); добавление того же `tag` с другим `path`/`format` — бросает ошибку конфликта.
  - `ProcessRuleValidator`: разрешает macOS имена без `.exe` (`Telegram`, `Discord Helper (Renderer)`), запрещает `/` и управляющие символы.
  - `RoutingRulesStore`: сохранение создаёт `.bak` предыдущей версии и атомарно обновляет `routing.json`; повреждённый `routing.json` переносится в `routing.json.bak` и возвращает `RoutingRules.default`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter RoutingRulesTests` → FAIL.

- [ ] **Step 3: Implement `RoutingRules.swift`**
  - Реализовать все валидаторы, `RuleSetRegistry` (на `Dictionary<String, RuleSetEntry>` с детерминированной сортировкой по ключу) и атомарную запись `fsync` + `replaceItemAt` / POSIX `rename`.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter RoutingRulesTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `RoutingRules.swift` и тесты.

---

### Task 5: `RussiaPackManager` и `RuleSetManager` (кэш `.srs` + `sing-box rule-set decompile`)

**Files:**
- Create: `Sources/MavlessokCore/Resources/inside_base.lst` (копия из `assets/`)
- Create: `Sources/MavlessokCore/Resources/outside_base.lst` (копия из `assets/`)
- Create: `Sources/MavlessokCore/RussiaPackManager.swift`
- Create: `Sources/MavlessokCore/RuleSetManager.swift`
- Create: `Tests/MavlessokCoreTests/RussiaPackAndRuleSetTests.swift`

**Interfaces:**
- Consumes: `RuleSetRegistry`, `sing-box` binary path
- Produces:
  - `struct RussiaPackManager: Sendable` (`ensureBase(in dataDir: URL) throws`, `parseList(_ raw: String) throws -> [String]`, `loadDomains(from jsonURL: URL) throws -> [String]`, `updateFromRemote(in dataDir: URL, fetcher: RemoteTextFetcher) async throws`)
  - `struct RuleSetResolution: Sendable { let readyPaths: [String: String]; let missingRequired: [String]; let missingOptional: [String] }`
  - `actor RuleSetManager` (`resolveRuleSets(rules: RoutingRules, dataDir: URL) -> RuleSetResolution`, `downloadAndVerify(tags: [String], dataDir: URL, singBoxPath: String, fetcher: RemoteDataFetcher) async -> [String: Result<URL, Error>]`)

- [ ] **Step 1: Write the failing tests**
  - `ensureBase` создаёт валидные `inside.json` (1 184 домена из `inside_base.lst`) и `outside.json` (39 доменов из `outside_base.lst`), а при повреждённом JSON перегенерирует из встроенной базы.
  - Парсер `.lst` удаляет пустые строки, `#`-комментарии и домены с суффиксом `.ua` (но НЕ `ua.example.com` и не `ukraine.com`!).
  - При ошибке/пустом/битом домене в удалённом `.lst` существующий `inside.json` на диске не затрагивается.
  - `RuleSetManager` с mock `RemoteDataFetcher` и реальным `sing-box` из `.cores/`:
    - Валидный `.srs` (скомпилированный в тесте через `sing-box rule-set compile`) проходит `sing-box rule-set decompile` и атомарно сохраняется в `geo-v1.13/{tag}.srs`.
    - Повреждённый `.srs` (случайные байты) проваливает `decompile`, отклоняется и **не перезаписывает** уже лежащий в кэше валидный `.srs`.
    - Разделение на `missingOptional` (`geosite-category-ads-all`, `geosite-telegram`, `geosite-discord`) и `missingRequired` (явный `geosite:netflix`), TTL 24 часа по `mtime`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter RussiaPackAndRuleSetTests` → FAIL.

- [ ] **Step 3: Implement `RussiaPackManager.swift` и `RuleSetManager.swift`**
  - Внедрить протоколы `RemoteTextFetcher` / `RemoteDataFetcher` с дефолтной `URLSession` реализацией (таймаут 10 с, жёсткий лимит чтения 32 МиБ через streaming/chunk check или `Content-Length` + buffer cap).
  - Валидация каждого домена по правилам `docs/02` §6 (длина <= 253, label 1..63, `[a-zA-Z0-9_-]`).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter RussiaPackAndRuleSetTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить ресурсы, менеджеры и тесты.

---

### Task 6: `DnsProbePacket`, `CoreLogObserver` и `XrayAccessLogParser` (+ Tier 2 запуск реальных ядер и тест 220ms TLS sniff)

**Files:**
- Create: `Sources/MavlessokCore/DnsProbePacket.swift`
- Create: `Sources/MavlessokCore/CoreLogObserver.swift`
- Create: `Sources/MavlessokCore/XrayAccessLogParser.swift`
- Create: `Tests/MavlessokCoreTests/ProbeAndCoreObserverTests.swift`

**Interfaces:**
- Consumes: `ConnectionSnapshot`
- Produces:
  - `enum DnsProbePacket { static func buildAQuery(domain: String, id: UInt16) throws -> Data; static func isValidResponse(_ answer: Data, expectedID: UInt16, requestLength: Int) -> Bool }`
  - `struct CoreSignalState: Equatable, Sendable { var ready = false; var route: Bool? = nil; var routeGeneration: UInt64 = 0; var fatal: String? = nil }`
  - `struct CoreLogObserver: Sendable { mutating func observeLine(_ line: String, core: CoreKind) }`
  - `struct XrayAccessLogParser: Sendable` (кольцевой буфер 250 элементов, `mutating func observeLine(_ line: String, now: Date) -> ConnectionSnapshot?`, `func snapshot() -> [ConnectionSnapshot]`)

- [ ] **Step 1: Write the failing tests (`docs/06` §1.3 #28–30 и §2 #2–3)**
  - `DnsProbePacket`: сборка A-запроса для `example.com`, валидный ответ проходит; неверный `txID`, `TC=1`, `RCODE!=0`, `ANCOUNT=0`, усечённый ответ длины <= запроса → `false`.
  - `CoreLogObserver`:
    - `sing-box` с ANSI `\u{1B}[36mINFO\u{1B}[0m[0001] sing-box started (` и без цвета; `FATAL` (обрезка до 500 символов); `missing default interface` (идемпотентно при повторном `false`) и `updated default interface`.
    - `xray` `[Warning] core: Xray 26.11.9 started`, `Failed to start`, `FATAL`, `[tun] failed to update interface`, `[tun] update interface `.
  - `XrayAccessLogParser`: фильтрация `:53` и `dns-out`, `-> proxy` / `==> proxy` → `rule = "rule"`, `>> direct` → `rule = "default"`, IPv6 в скобках `[2606:4700:4700::1111]:443`, кольцевой буфер 250 записей.
  - **Tier 2 реальные ядра (без root)**:
    - Запуск реального `.cores/sing-box` с минимальным non-TUN конфигом и проверка получения `ready == true` < 5 с и чистого выхода по `SIGTERM`.
    - Запуск реального `.cores/xray` с `socks` inbound на эфемерном порту + `freedom` и проверка получения `ready == true` < 5 с и чистого выхода по `SIGTERM`.
    - **`waits_for_delayed_https_name_before_routing`**: локальный `sing-box` с `socks` inbound, 2 mock TCP-листенера (`proxy` и `direct`), клиент шлёт TLS `ClientHello` с задержкой `220ms` — при `100ms` соединение приходит в `direct`, при `500ms` — в `proxy`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter ProbeAndCoreObserverTests` → FAIL.

- [ ] **Step 3: Implement `DnsProbePacket.swift`, `CoreLogObserver.swift`, `XrayAccessLogParser.swift`**
  - Точное соответствие битовым маскам из `docs/03` §4.1 (`answer[2] & 0x82 == 0x80`, `answer[3] & 0x0f == 0`, `ANCOUNT > 0`) и `docs/01` §6.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter ProbeAndCoreObserverTests` → PASS (включая реальные ядра и 220ms TLS sniff тест).

- [ ] **Step 5: Commit**
  - Закоммитить пакеты/наблюдатели и тесты.

---

### Task 7: `SystemNetworkParsers` (чистые парсеры macOS-утилит, MTU и внешнего IP)

**Files:**
- Create: `Sources/MavlessokCore/SystemNetworkParsers.swift`
- Create: `Tests/MavlessokCoreTests/SystemNetworkParsersTests.swift`

**Interfaces:**
- Produces:
  - `enum SystemNetworkParsers` (все методы чистые `static func`, без вызовов процессов):
    - `computeTunMTU(physicalMTU: Int?) -> Int` (`docs/03` §3.1 #8)
    - `parseRouteGetDefault(_ output: String) -> String?` (`interface: en0`, игнорируя или явно помечая `utun*`)
    - `parseNetstatPrimaryPhysicalInterface(_ output: String, excludingUtun: String?) -> String?` (запасной парсер `netstat -rn -f inet` для обхода активного `utun`)
    - `parseIfconfigInterface(_ output: String) -> (mtu: Int?, ipv4: String?)`
    - `pickFreeUtunName(existingInterfaces: [String], range: ClosedRange<Int> = 99...199) -> String?`
    - `parseNetworkServiceOrder(_ output: String) -> [String: String]` (`device -> serviceName`, пропуская отключённые `(*)`)
    - `parseNetworksetupDNSServers(_ output: String) -> [String]` (`"There aren't any DNS Servers..."` → `[]`)
    - `parseBSDPingMillis(_ output: String) -> Int?` (`time=14.321 ms` → `15`, `time=0.412 ms` → `1`, `Request timeout` / потеря пакетов → `nil`)
    - `parseExternalIP(_ body: String) -> String?` (`trim()`, 1..64 символов, строгий IPv4/IPv6 без HTML)

- [ ] **Step 1: Write the failing tests (`docs/06` §1.3 #31–32, #34)**
  - Все значения `computeTunMTU`: `1500→1400`, `1492→1392`, `1480→1380`, `1400→1300`, `1300→1280`, `9000→1420`, `0→1400`, `nil→1400`, `1279→1400`.
  - Фикстуры реального вывода macOS для `route -n get default`, `netstat -rn -f inet`, `ifconfig en0`, `ifconfig -l`, `networksetup -listnetworkserviceorder` (в т.ч. отключённые `(*)` сервисы и сервисы с пробелами/слэшами `"USB 10/100/1000 LAN"`), `networksetup -getdnsservers`, BSD `ping`, `parseExternalIP`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter SystemNetworkParsersTests` → FAIL.

- [ ] **Step 3: Implement `SystemNetworkParsers.swift`**
  - Написать чистые, безопасные к локалям/пустым строкам парсеры.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter SystemNetworkParsersTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `SystemNetworkParsers.swift` и тесты + прогнать полный `swift test` для всей `MavlessokCore` (`MavlessokCoreTests`).
