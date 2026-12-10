# План 02: `MavlessokHelper` (LaunchDaemon, SessionActor и IPC)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Реализовать привилегированный демон `MavlessokHelper` (`MavlessokHelperKit` + тонкий `@main` бинарник `MavlessokHelper`), который единолично управляет жизненным циклом ядер `sing-box`/`xray`, `utun<N>`, журналом восстановления DNS (`dns-restore.json`), активной проверкой `DnsProbe` и безопасным NDJSON Unix-сокетом с покрытием тестами без root.

**Architecture:** Вся логика помещается в библиотеку `MavlessokHelperKit` (зависит от `MavlessokCore`), разделена на независимые протоколированные адаптеры (`CoreRunner`, `NetworkController`, `DnsProbeTransport`), что позволяет прогонять детерминированные тесты `SessionActor`, журнала DNS и IPC-сервера через `FakeCore` (`/bin/sh`) и non-root сокет `/tmp/mavlessok-test-<pid>.sock`. Тонкий CLI-бинарник `MavlessokHelper` запускает `UnixSocketServer`, перехватывает `SIGTERM`/`SIGINT` и поддерживает отладочный страховочный флаг `--auto-stop-seconds <N>`.

**Tech Stack:** Swift 6.1, `MavlessokCore`, `Darwin` (`posix_spawn`, `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `proc_pidpath`, `getifaddrs`, `F_FULLFSYNC`), `Foundation`, `Testing` framework.

**Spec:** `docs/03-session-lifecycle-and-reliability.md` (разделы 1–4, 6–7), `docs/05-macos-architecture-blueprint.md` (разделы 1, 2, 4, 5, 6), `docs/06-testing-and-verification-plan.md` (Уровень 2 #4–5, Уровень 3 защита `--auto-stop-seconds`).

## Global Constraints

- Единственный владелец сессии — актор `SessionActor` (строгая сериализация `connect`, `replace`, `refresh`, `disconnect`, `resetNetwork`, `exit`).
- Защита от гонок: монотонный `epoch` инкрементируется *до* отправки команды отмены/остановки; каждый шаг `launch()` проверяет `epoch == attemptEpoch` и при расхождении немедленно возвращает `cancelled` (`START_CANCELLED`) с откатом.
- Упорядочение статусов: монотонный `revision` для каждого `SessionStatus`.
- Критичные инварианты запуска и очистки:
  1. Никогда не менять системный DNS до получения сигнала готовности ядра **и** подтверждения появления `utun<N>` в ОС.
  2. Никогда не публиковать `Ready` до прохождения активной `DnsProbe`.
  3. Запись `dns-restore.json` (`F_FULLFSYNC`) выполняется **строго до** применения системного DNS; при откате шаги, упавшие с ошибкой, остаются в журнале.
  4. Временный JSON-конфиг с секретами создаётся с правами `0600` и удаляется при **любом** исходе (`stop`, `FATAL`, таймаут 30 с, отмена `epoch`, `SIGTERM` хелпера).
- Мягкая остановка ядра: `SIGTERM` (ожидание 2.5 с) → `SIGKILL` для всей группы процессов (`setpgid`), ожидание потоков чтения stdout/stderr.
- `DnsProbe`: каждые 10 с, таймаут 3 с; единичный сбой при стабильной сети → быстрый повтор через 3 с без перехода в `degraded`; переход в `degraded` при `failedProbes >= 2` или потере маршрута; не более одного `recovery_restart` на эпизод `changed_route`.
- Безопасность IPC: `/var/run/mavlessok` (`0755 root:wheel`), сокет (`0666`), проверка `LOCAL_PEERCRED` (`cr_uid`) против разрешённого UID + валидация путей `data_dir` на отсутствие traversal и принадлежность разрешённому UID.

## Review Focus

1. **Повторный старт после краша с незакрытым `dns-restore.json`**: при запуске `MavlessokHelper` или перед новым `launch()` журнал должен восстанавливать DNS; если один сервис недоступен (кабель отключён), успешные шаги удаляются, а неудавшийся сохраняется в журнале с ошибкой этапа `dns_restore`. → Тест в Task 3.
2. **Отмена `launch()` по `epoch` во время ожидания готовности ядра**: не должно быть ни одного вызова `applyDNS`, созданный процесс ядра должен быть остановлен, временный JSON-конфиг удалён, статус возвращён к `disconnected / cancelled`. → Тест в Task 4.
3. **Зависание / падение ядра с `FATAL` после таймаута 1 с**: проверка `check_running()` каждые 50 мс прерывает ожидание готовности немедленно (не ждёт все 30 с), переводит статус в `failed`, удаляет конфиг и НЕ меняет DNS. → Тест в Task 4.
4. **Сон / пробуждение (>= 15 с разрыва тиков) и гистерезис `DnsProbe`**: скачок времени выставляет `changed_route = true` и `resume_or_stall`; 2 провала при `changed_route` делают ровно 1 `recovery_restart` (`retried = true`), а последующие провалы переводят в `degraded`, не уходя в бесконечный цикл рестартов. → Тест в Task 4.
5. **Подмена `data_dir` / traversal по IPC и отказ неавторизованному UID**: путь с `..` или симлинк наружу из `data_dir` (например, `/etc/passwd`) отклоняется до запуска ядра; подключение от чужого UID отклоняется при `accept()`. → Тест в Task 5.

---

### Task 1: `RollingLogger` (ротация 8 МиБ, `debug.enabled`, 6 debug-файлов)

**Files:**
- Modify: `Package.swift` (добавить `MavlessokHelperKit`, `MavlessokHelper`, `MavlessokHelperTests`)
- Create: `Sources/MavlessokHelperKit/RollingLogger.swift`
- Create: `Tests/MavlessokHelperTests/RollingLoggerTests.swift`

**Interfaces:**
- Consumes: `Foundation`
- Produces:
  - `actor RollingLogger` (`init(logsDirectory: URL, prefix: String = "mavlessok-helper", maxBytes: UInt64 = 8 * 1024 * 1024, maxDebugFiles: Int = 6)`, `var isDebugEnabled: Bool`, `func log(level: LogLevel, message: String)`, `func logCoreLine(sessionID: UInt64, core: CoreKind, line: String)`, `static func setDebugMarker(enabled: Bool, in logsDirectory: URL) throws`)

- [ ] **Step 1: Write the failing test (`docs/06` §1.3 #33 + `docs/03` §6.1)**
  - `prunes_old_debug_and_legacy_timestamped_logs`: создаёт 10 debug-файлов с разными mtime в temp-директории + `mavlessok-helper_latest.log`; после инициализации остаётся ровно 6 самых свежих debug-файлов, а `latest.log` не удалён.
  - Проверка ротации при превышении порога (в тесте задаём `maxBytes: 512`): `latest.log` переименовывается в `latest.1.log`.
  - Без маркера `debug.enabled` строки `logCoreLine` не пишутся; с маркером пишутся в формате `[session=1 sing-box] ...`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter RollingLoggerTests` → FAIL.

- [ ] **Step 3: Implement `RollingLogger.swift` and update `Package.swift`**
  - В `Package.swift` объявить `MavlessokHelperKit` (depends on `MavlessokCore`), `MavlessokHelper` (depends on `MavlessokHelperKit`), `MavlessokHelperTests`.
  - Реализовать файловую запись, проверку `debug.enabled` при инициализации, ротацию `8 MiB`, очистку лишних `*_debug_*.log` (сохраняя 6 новейших).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter RollingLoggerTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `Package.swift` обновление и `RollingLogger`.

---

### Task 2: `CoreProcess` (`posix_spawn` + `setpgid` + `SIGTERM`/2.5s/`SIGKILL` + удаление конфига)

**Files:**
- Create: `Sources/MavlessokHelperKit/CoreProcess.swift`
- Create: `Tests/MavlessokHelperTests/CoreProcessTests.swift`

**Interfaces:**
- Consumes: `CoreKind`, `CoreLogObserver`, `CoreSignalState`
- Produces:
  - `protocol CoreProcessProtocol: AnyObject, Sendable` (`func start() throws`, `func isRunning() -> Bool`, `func exitCode() -> Int32?`, `func stop() async`, `func currentSignals() -> CoreSignalState`, `func xrayConnectionsSnapshot() -> [ConnectionSnapshot]`)
  - `final class PosixCoreProcess: CoreProcessProtocol, @unchecked Sendable` (`init(core: CoreKind, binaryPath: String, configData: Data, tempConfigDirectory: URL, onLine: @Sendable @escaping (String) -> Void)`)

- [ ] **Step 1: Write the failing test**
  - Через `/bin/sh` скрипт:
    - Пишет готовую строку в stdout, проверяем `isRunning() == true`, `stop()` посылает `SIGTERM`, процесс завершается, временный JSON-конфиг (`0600`) удалён с диска.
    - Скрипт, игнорирующий `SIGTERM` (`trap '' TERM; sleep 30`): `stop()` ждёт таймаут (в тесте параметризуемый `gracefulTimeout: Duration = .milliseconds(300)`), затем шлёт `SIGKILL` всей группе `-pgid` и завершается чисто, удаляя конфиг.
    - Перенаправление и парсинг stdout/stderr параллельно без deadlock буфера pipe.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter CoreProcessTests` → FAIL.

- [ ] **Step 3: Implement `CoreProcess.swift`**
  - Создавать конфиг в `tempConfigDirectory` с правами `0600` до `posix_spawn`.
  - Использовать `posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT))` и `posix_spawnattr_setpgroup(&attr, 0)` для изоляции группы процесса.
  - Читать stdout и stderr в отдельных задачах до EOF, обновляя `CoreLogObserver` и `XrayAccessLogParser` под локом/актором; гарантированно удалять конфиг в `stop()` и `deinit`.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter CoreProcessTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `CoreProcess.swift` и тесты.

---

### Task 3: `MacNetworkManager` и `DnsRestoreJournal` (`utun`, `networksetup`, `F_FULLFSYNC`)

**Files:**
- Create: `Sources/MavlessokHelperKit/DnsRestoreJournal.swift`
- Create: `Sources/MavlessokHelperKit/MacNetworkManager.swift`
- Create: `Tests/MavlessokHelperTests/MacNetworkManagerTests.swift`

**Interfaces:**
- Consumes: `SystemNetworkParsers`
- Produces:
  - `struct DnsRestoreEntry: Codable, Equatable, Sendable { let serviceName: String; let originalServers: [String] }`
  - `actor DnsRestoreJournal` (`init(fileURL: URL)`, `func record(_ entries: [DnsRestoreEntry]) throws`, `func loadEntries() throws -> [DnsRestoreEntry]`, `func removeRecovered(services: Set<String>) throws`)
  - `protocol CommandExecutor: Sendable` (`func run(_ executable: String, arguments: [String]) async throws -> (exitCode: Int32, stdout: String, stderr: String)`)
  - `protocol NetworkControlling: Sendable` (`func pickFreeUtun() async throws -> String`, `func utunExists(_ name: String) async -> Bool`, `func detectPhysicalMTU(excludingUtun: String?) async -> Int`, `func applyTunDNS(_ dnsIP: String, core: CoreKind) async throws -> [DnsRestoreEntry]`, `func restoreDNSFromJournal() async throws`, `func flushDNSCache() async`)
  - `final class MacNetworkManager: NetworkControlling`

- [ ] **Step 1: Write the failing tests**
  - `DnsRestoreJournal`:
    - `record` сохраняет атомарно с `fsync` + `F_FULLFSYNC`, повторное чтение возвращает те же сервисы.
    - Симуляция частичного восстановления через mock `CommandExecutor`: для `Wi-Fi` `networksetup -setdnsservers` успешен, для `USB LAN` возвращает ошибку → `Wi-Fi` убран из `dns-restore.json`, `USB LAN` остался в журнале, метод пробрасывает явную ошибку.
    - Пустой `originalServers` восстанавливается через `networksetup -setdnsservers "<Service>" Empty`; непустой — передаёт исходные IP аргументами; при восстановлении вызываются `dscacheutil -flushcache` и `killall -HUP mDNSResponder`.
  - Подбор `utun<N>` и физического MTU с mock `CommandExecutor`: при активном `utun99` выбирается `utun100`; физический интерфейс ищется в обход `utun*`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter MacNetworkManagerTests` → FAIL.

- [ ] **Step 3: Implement `DnsRestoreJournal.swift` и `MacNetworkManager.swift`**
  - Добавить поддержку различия поведения `sing-box` vs `xray` в `applyTunDNS` (с возможностью переключения стратегии для `sing-box` по результатам Tier 3 проверки `scutil --dns`, но всегда с записью исходных DNS в `dns-restore.json` до вмешательства!).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter MacNetworkManagerTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `DnsRestoreJournal`, `MacNetworkManager` и тесты.

---

### Task 4: `SessionActor` (машина состояний, `epoch`/`revision`, `DnsProbe`, `tick()`, `--auto-stop-seconds`)

**Files:**
- Create: `Sources/MavlessokHelperKit/DnsProbeClient.swift`
- Create: `Sources/MavlessokHelperKit/ClashAPIClient.swift`
- Create: `Sources/MavlessokHelperKit/SessionActor.swift`
- Create: `Tests/MavlessokHelperTests/SessionActorTests.swift`

**Interfaces:**
- Consumes: `ProfileParser`, `SingBoxConfigBuilder`, `XrayConfigBuilder`, `RuleSetManager`, `RussiaPackManager`, `DnsProbePacket`, `CoreProcessProtocol`, `NetworkControlling`, `RollingLogger`, `DiagnosticBuffer`
- Produces:
  - `protocol DnsProbeTransport: Sendable { func sendQuery(_ packet: Data, port: UInt16, timeoutSeconds: TimeInterval) async throws -> Data }`
  - `protocol ClashAPIFetching: Sendable { func fetchConnections(port: UInt16, secret: String) async throws -> [ConnectionSnapshot] }`
  - `actor SessionActor`:
    - `func connect(url: String, rules: RoutingRules, dataDir: URL, replace: Bool) async -> IPCCommandResult`
    - `func refresh(rules: RoutingRules, dataDir: URL) async -> IPCCommandResult`
    - `func disconnect() async -> IPCCommandResult`
    - `func resetNetwork() async -> IPCCommandResult`
    - `func notifyNetworkChange(reason: NetworkChangeReason) async`
    - `func currentStatus() -> SessionStatus`
    - `func connections() async -> [ConnectionSnapshot]`
    - `func diagnostics(appVersion: String) -> DiagnosticExport`
    - `func shutdown() async`

- [ ] **Step 1: Write the failing tests (`docs/06` §2 #4 + Review Focus)**
  - `delayed_tun_failure_never_changes_dns_and_retry_activates_once`: `FakeCore` на `/bin/sh` ждёт 300мс, пишет `FATAL configure tun interface`, выходит с кодом 1 → `applyTunDNS` вызван **0 раз**, конфиг удалён, статус `failed`; при повторном `connect` с успешным `FakeCore` + успешной `DnsProbe` статус `starting / configuration` → `starting / singbox_tun` → `starting / dns_apply` → `ready / verified_dns`, `applyTunDNS` вызван **1 раз**.
  - `cancelled_start_never_confirms_tun`: вызываем `connect` на медленном `FakeCore` (ждёт 2 с перед сигналом готовности), через 100 мс вызываем `disconnect()` → `epoch` меняется, `utunExists` и `applyTunDNS` не вызываются (либо DNS гарантированно не меняется), `FakeCore` убит, статус `disconnected / cancelled`.
  - `dns_probe_hysteresis_and_single_recovery_restart`:
    - 1 провал `DnsProbe` при стабильной сети не переводит в `degraded` и планирует повтор через 3 с;
    - смена маршрута (`notifyNetworkChange(.wake)`) + 2 провала вызывают ровно **1** `recovery_restart`, а последующие 2 провала переводят в `degraded / dns_probe` без повторного перезапуска.
  - `pending_rules_do_not_drop_active_session`: при `refresh` с отсутствующим обязательным `.srs` активная сессия остаётся `ready`, а при завершении загрузки (через инъецированный `RuleSetManager`) правила применяются автоматически.
  - `auto_stop_seconds_triggers_clean_cleanup`: при включённом `autoStopSeconds` сессия автоматически вызывает `disconnect()` по истечении таймера.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter SessionActorTests` → FAIL.

- [ ] **Step 3: Implement `DnsProbeClient.swift`, `ClashAPIClient.swift`, `SessionActor.swift`**
  - В `SessionActor` читать домен пробы из `MAVLESSOK_DNS_PROBE_NAME` (с fallback на `VLESSOK_DNS_PROBE_NAME`, далее `"example.com"`).
  - Реализовать эфемерное выделение UDP/TCP портов `127.0.0.1:0` (через BSD `socket` + `bind` + `getsockname` + немедленное закрытие перед передачей порта ядру, с ретраем при редкой коллизии).
  - В `tick()` (каждые 300 мс) использовать `Date().timeIntervalSince(lastTickDate) >= 15.0` для детекта сна/зависания (`resume_or_stall`).
  - В `ClashAPIClient` принудительно выставлять `connectionProxyDictionary = [:]` в `URLSessionConfiguration.ephemeral`, чтобы запрос к `127.0.0.1:<clash_port>` никогда не шёл через системный прокси.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter SessionActorTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `SessionActor` и все тесты.

---

### Task 5: `UnixSocketServer` (`LOCAL_PEERCRED`, path validation) и бинарник `MavlessokHelper`

**Files:**
- Create: `Sources/MavlessokHelperKit/PathSecurity.swift`
- Create: `Sources/MavlessokHelperKit/UnixSocketServer.swift`
- Create: `Sources/MavlessokHelper/main.swift` (или `@main`)
- Create: `Tests/MavlessokHelperTests/UnixSocketServerTests.swift`

**Interfaces:**
- Consumes: `IPCEnvelope`, `SessionActor`
- Produces:
  - `enum PathSecurity { static func validateDataDirectory(_ path: String, expectedOwnerUID: uid_t) throws -> URL }`
  - `final class UnixSocketServer` (`init(socketPath: String, allowedUID: uid_t, sessionActor: SessionActor, logger: RollingLogger, coresVersionProvider: ...)`, `func start() async throws`, `func stop() async`)
  - CLI `MavlessokHelper` с аргументами `--socket-path <path>`, `--allowed-uid <uid>`, `--cores-dir <dir>`, `--auto-stop-seconds <N>`

- [ ] **Step 1: Write the failing tests (`docs/06` §2 #5 + Review Focus)**
  - Поднять `UnixSocketServer` на `/tmp/mavlessok-test-<pid>.sock` с `allowedUID = getuid()`:
    - Команды `hello`, `status`, `set_debug_logging` возвращают корректные NDJSON ответы; подписка получает push `session_status`.
    - Поднять сервер с `allowedUID = getuid() + 1` → клиент с текущим `uid` получает разрыв соединения / ошибку авторизации по `LOCAL_PEERCRED`.
    - `PathSecurity.validateDataDirectory`: отклоняет относительные пути, `..` traversal, симлинк наружу и директорию, принадлежащую другому UID.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter UnixSocketServerTests` → FAIL.

- [ ] **Step 3: Implement `PathSecurity.swift`, `UnixSocketServer.swift`, `MavlessokHelper/main.swift`**
  - При старте `MavlessokHelper`:
    1. Инициализировать `RollingLogger`.
    2. Немедленно вызвать `restoreDNSFromJournal()` для восстановления после возможного краша предыдущего запуска.
    3. Настроить `DispatchSource.makeSignalSource` на `SIGTERM` и `SIGINT` (и `signal(SIGPIPE, SIG_IGN)`!), чтобы при остановке демона вызвать `await sessionActor.shutdown()` и удалить файл сокета.
    4. Проверить владельца/права каталога сокета (`/var/run/mavlessok` `0755`, сокет `0666` с локальным `umask` или `chmod`).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter UnixSocketServerTests` и общий `swift test` для Core + Helper → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `UnixSocketServer`, `MavlessokHelper` и тесты.
