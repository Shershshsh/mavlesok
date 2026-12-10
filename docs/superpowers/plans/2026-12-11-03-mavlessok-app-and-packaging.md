# План 03: `MavlessokApp`, упаковка `.app` и Tier 3 Live Smoke

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Реализовать нативный SwiftUI + AppKit клиент `MavlessokApp` (`MavlessokAppKit` + тонкий `@main`), скрипт сборки подписанного ad-hoc бандла `Mavlessok.app` со вшитым хелпером/ядрами и провести полную Tier 3 live-верификацию TUN на реальном Mac.

**Architecture:** `MavlessokAppKit` инкапсулирует хранение профилей (`KeychainStore` + метаданные), IPC-клиент (`HelperClient`), установщик/деинсталлятор `LaunchDaemon` (`HelperInstaller`), сетевые сервисы (`BypassPingService`, `ExternalIPService`, `ProcessDiscoveryService`, `NetworkEventMonitor`), состояние маршрутизации с 50-шаговым Undo/Redo и все SwiftUI View в тёмной палитре `vlessok` v1.2.9. `MavlessokApp` объединяет главное окно, окно «Монитор соединений», `MenuBarExtra`/`NSStatusItem` и macOS-жизненный цикл (`Cmd+W` скрывает окно, `Cmd+Q` чисто отключает VPN перед выходом).

**Tech Stack:** Swift 6.1, SwiftUI, AppKit, Security (`Keychain`), Network (`NWPathMonitor`), UniformTypeIdentifiers, `MavlessokCore`, `Testing` framework, `codesign`, `bash`.

**Spec:** `docs/03-session-lifecycle-and-reliability.md` (раздел 5), `docs/04-ui-and-ux-spec.md`, `docs/05-macos-architecture-blueprint.md` (разделы 1–3, 5, 6), `docs/06-testing-and-verification-plan.md` (Уровень 2 #6, Уровень 3).

## Global Constraints

- Визуальная система: строгие hex-токены из `docs/04` §1 (`#0b0f17`, `#111827`, `#131b2b`, `#0c1220`, `#1a2438`, `#e6edf7`, `#94a3b8`, `#64748b`, `#34d399`, `#f59e0b`, `#f87171`, `#a78bfa`), шрифты `SF Pro` + `SF Mono` (`tabular-nums`).
- Размеры окон: Главное окно `460 × 660` (min `380 × 540`), «Монитор соединений» `680 × 600` (min `400 × 440`). Стандартный системный titlebar macOS (без фейковых кнопок).
- UX-поведение macOS:
  - Закрытие главного окна (`Cmd+W` / красный кружок) **скрывает окно в Menu Bar без разрыва VPN**; клик в Dock или Menu Bar возвращает окно.
  - Явный `Quit` (`Cmd+Q` или «Выход» в Menu Bar) **сначала выполняет чистый `disconnect()`** и лишь затем завершает GUI-процесс.
  - Профили: автозаполнение имени из `#remark` (`removingPercentEncoding`), валидация `ProfileParser.parse` перед сохранением, авто-выбор последнего активного профиля, переключение профиля в `ready`/`degraded` вызывает `replace`, секретные URL хранятся в **macOS Keychain** без `kSecUseDataProtectionKeychain`.
  - Маршрутизация: Undo/Redo до **50 шагов** (`Cmd+Z` / `Cmd+Shift+Z` не перехватываются, когда фокус в текстовом поле), многострочная вставка в поле доменов, мгновенное применение при живой сессии (`refresh`), 4 быстрых Geo-пресета.
- Безопасность установки хелпера: бинарник хелпера в `/Library/PrivilegedHelperTools/com.mavlessok.helper` (`root:wheel`, `755`), ядра и `.dat` в `/Library/Application Support/com.mavlessok.helper/bin/` (`root:wheel`, `755`/`644`), plist в `/Library/LaunchDaemons/com.mavlessok.helper.plist` (`root:wheel`, `644`).

## Review Focus

1. **Keychain при ad-hoc подписи (`codesign --sign -`)**: отказ от `kSecUseDataProtectionKeychain` (иначе `-34018` без entitlements), корректная обработка `errSecItemNotFound`/`errSecAuthFailed` без краша и без попадания секретных ссылок в `profiles-meta.json` или лог. → Тест с протоколом `SecretStore` в Task 1.
2. **Устаревшие ответы `ExternalIP` и `BypassPing` после смены `session_id` / отключения**: проверка `sessionID` и `selectedProfileID` перед обновлением UI; `URLSessionConfiguration.ephemeral` без системных прокси и редиректов (`redirects = 0`), таймаут 3 с, чтение <= 256 байт. → Тесты в Task 2.
3. **Гонки статусов `revision` и `Cmd+Z` внутри текстовых полей**: отбрасывание `SessionStatus` с `revision <= lastStatus.revision`; Undo/Redo стек на 50 шагов обрезается корректно и игнорирует шорткаты при `@FocusState != nil`. → Тесты в Task 4.
4. **Агрегация и сортировка в «Мониторе соединений»**: фильтрация `:53` и `block`, дедупликация строго по ключу `processName|host:port|routeName|rule|network` (сумма трафика, минимальный `start`), первичная группировка обычных приложений выше `"Служба ОС"`, 3-фазный цикл сортировки (`desc` → `asc` → `none`), сброс фильтра процессов при смене `session_id`. → Тесты в Task 4.
5. **macOS DNS / `sing-box auto_route` / IPv6-утечки при живом тесте**: в Tier 3 обязательно проверить `scutil --dns` для `sing-box` vs `xray`, чтобы убедиться в отсутствии IPv6 DNS-утечек мимо `utun` и полном откате `scutil --dns`/`networksetup`/`ifconfig` после отключения или `kill -9`. → Чек-лист в Task 7.

---

### Task 1: `ProfileStore`, `KeychainStore` и `HelperClient` (IPC клиент с переподключением)

**Files:**
- Modify: `Package.swift` (добавить `MavlessokAppKit`, `MavlessokApp`, `MavlessokAppTests`)
- Create: `Sources/MavlessokAppKit/KeychainStore.swift`
- Create: `Sources/MavlessokAppKit/ProfileStore.swift`
- Create: `Sources/MavlessokAppKit/HelperClient.swift`
- Create: `Tests/MavlessokAppTests/ProfileAndHelperClientTests.swift`

**Interfaces:**
- Consumes: `MavlessokCore` (`ProfileParser`, `IPCEnvelope`, `SessionStatus`, `RoutingRules`, `ConnectionSnapshot`, `DiagnosticExport`)
- Produces:
  - `protocol SecretStore: Sendable { func saveURL(_ url: String, for id: UUID) throws; func loadURL(for id: UUID) throws -> String?; func deleteURL(for id: UUID) throws }`
  - `final class KeychainStore: SecretStore`
  - `struct ProfileItem: Identifiable, Codable, Equatable, Sendable { let id: UUID; var name: String; var url: String }` (в `profiles-meta.json` сохраняется только `{ id, name }`, URL подтягивается из `SecretStore`)
  - `final class ProfileStore` (`loadProfiles()`, `addProfile(name:url:)`, `updateProfile(id:name:url:)`, `deleteProfile(id:)`, `selectedProfileID`)
  - `protocol HelperControlling: Sendable` (`func connectSocket() async throws`, `func hello(appVersion: String) async throws -> HelloReply`, `func connectSession(...)`, `func refreshSession(...)`, `func disconnectSession()`, `func resetNetwork()`, `func fetchConnections() async throws -> [ConnectionSnapshot]`, `func fetchDiagnostics() async throws -> DiagnosticExport`, `func notifyNetworkChange(_ reason: NetworkChangeReason) async`, `func setDebugLogging(_ enabled: Bool) async throws`, `var statusStream: AsyncStream<HelperPushEvent>`)

- [ ] **Step 1: Write the failing tests**
  - `ProfileStore` с `InMemorySecretStore`:
    - При добавлении профиля с пустым именем и `#My%20Server` имя автозаполняется как `"My Server"`.
    - Невалидная ссылка отклоняется `ProfileParser.parse` и не пишется ни в метаданные, ни в `SecretStore`.
    - Метаданные на диске (`profiles-meta.json`) НЕ содержат URL-строку с UUID/паролем.
  - `HelperClient` против локального тестового `UnixSocketServer` (из `MavlessokHelperKit` или mock-сокета): `hello`, получение push `session_status`, автоматическое переподключение при перезапуске сокета.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter ProfileAndHelperClientTests` → FAIL.

- [ ] **Step 3: Implement `KeychainStore.swift`, `ProfileStore.swift`, `HelperClient.swift`**
  - В `KeychainStore`: `kSecClassGenericPassword`, `kSecAttrService = "com.mavlessok.profiles"`, `kSecAttrAccount = id.uuidString`, **без** `kSecUseDataProtectionKeychain`.
  - В `HelperClient`: NDJSON reader + correlation table по `id` + push-события в `AsyncStream`.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter ProfileAndHelperClientTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить обновление `Package.swift`, `ProfileStore`, `KeychainStore`, `HelperClient` и тесты.

---

### Task 2: Сервисы macOS (`BypassPingService`, `ExternalIPService`, `ProcessDiscoveryService`, `NetworkEventMonitor`)

**Files:**
- Create: `Sources/MavlessokAppKit/BypassPingService.swift`
- Create: `Sources/MavlessokAppKit/ExternalIPService.swift`
- Create: `Sources/MavlessokAppKit/ProcessDiscoveryService.swift`
- Create: `Sources/MavlessokAppKit/NetworkEventMonitor.swift`
- Create: `Tests/MavlessokAppTests/MacServicesTests.swift`

**Interfaces:**
- Consumes: `ProfileParser`, `SystemNetworkParsers`
- Produces:
  - `protocol ExternalIPFetching: Sendable { func fetchCurrentIP() async -> String? }`
  - `protocol BypassPinging: Sendable { func measurePing(profileURL: String) async -> Int? }`
  - `struct DiscoveredProcess: Identifiable, Equatable, Sendable { let id: String; let name: String; let isRegularApp: Bool; let bundleIdentifier: String?; let iconPNG: Data? }`
  - `protocol ProcessDiscovering: Sendable { func listProcesses() async -> [DiscoveredProcess] }`
  - `final class NetworkEventMonitor` (`NWPathMonitor` + `NSWorkspace.didWakeNotification` → callback `NetworkChangeReason`)

- [ ] **Step 1: Write the failing tests (`docs/06` §2 #6 + Review Focus)**
  - `ExternalIPService` с mock HTTP-транспортом (`URLProtocol`):
    - Первый источник вернул HTML (`<!DOCTYPE html>...`), второй вернул `"198.51.100.42\n"` → сервис пропускает HTML и возвращает `"198.51.100.42"`.
    - Проверяет отсутствие редиректов (`302` отвергается) и отсечку ответа > 256 байт.
  - `BypassPingService`: нормализация `hy2://pass@127.0.0.1:443,20000-30000` к первому порту; успешный TCP-пинг на локальный mock TCP-сервер возвращает `>= 1` мс; при закрытом порте вызывает fallback parser на BSD `ping`.
  - `ProcessDiscoveryService` (`docs/06` §2 #6): на реальном macOS находит хотя бы одно регулярное приложение (или собственный процесс test runner) и успешно конвертирует иконку `NSImage` в непустой PNG (`Data`).

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter MacServicesTests` → FAIL.

- [ ] **Step 3: Implement все 4 сервиса**
  - `BypassPingService`: `if_nametoindex(iface)`, `setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, ...)`, неблокирующий `connect` + `poll` с таймаутом 2.5 с, fallback `/sbin/ping -c 1 -t 2 -b <iface> <ip>`.
  - `ExternalIPService`: последовательный опрос `https://api.ipify.org`, `https://ifconfig.me/ip`, `https://icanhazip.com`; `URLSessionConfiguration.ephemeral` (`connectionProxyDictionary = [:]`, `timeoutIntervalForRequest = 3.0`), `URLSessionTaskDelegate` блокирующий redirect (`completionHandler(nil)`), ограничение чтения <= 256 байт и валидация `SystemNetworkParsers.parseExternalIP`.
  - `ProcessDiscoveryService`: `NSWorkspace.shared.runningApplications` (`activationPolicy == .regular`) + `proc_listallpids` / `proc_pidpath` из `Darwin` для фоновых процессов.

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter MacServicesTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить сервисы и тесты.

---

### Task 3: `HelperInstaller` (`LaunchDaemon` установка / обновление / удаление)

**Files:**
- Create: `Sources/MavlessokAppKit/HelperInstaller.swift`
- Create: `Tests/MavlessokAppTests/HelperInstallerTests.swift`

**Interfaces:**
- Consumes: `Bundle.main` (пути к ресурсам в `Contents/Helpers/` или `Contents/Resources/`)
- Produces:
  - `struct HelperInstallPaths: Sendable` (`/Library/PrivilegedHelperTools/com.mavlessok.helper`, `/Library/Application Support/com.mavlessok.helper/bin`, `/Library/LaunchDaemons/com.mavlessok.helper.plist`)
  - `enum HelperInstaller`:
    - `static func buildLaunchDaemonPlist(allowedUID: uid_t, coresDirectory: String) -> Data`
    - `static func buildInstallShellScript(bundlePaths: ..., allowedUID: uid_t) -> String`
    - `static func buildUninstallShellScript() -> String`
    - `static func install() async throws` (через `NSAppleScript` / `/usr/bin/osascript` с `do shell script "..." with administrator privileges`)
    - `static func uninstall() async throws`

- [ ] **Step 1: Write the failing tests**
  - Проверка генерируемого `com.mavlessok.helper.plist` через `PropertyListSerialization`: `Label == "com.mavlessok.helper"`, `RunAtLoad == true`, `KeepAlive == true`, `ProgramArguments` содержат `--allowed-uid <uid>` и `--cores-dir`.
  - Проверка install/uninstall shell-скриптов: корректное экранирование путей с пробелами, порядок `bootout` → копирование → `chown root:wheel` → `chmod 755`/`644` → `bootstrap system`, и при удалении `bootout` → `rm -rf`.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter HelperInstallerTests` → FAIL.

- [ ] **Step 3: Implement `HelperInstaller.swift`**
  - Надёжное shell-экранирование всех путей и выполнение привилегированного скрипта через `Process` `/usr/bin/osascript` с разбором ошибки отмены пользователем (`User canceled`).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter HelperInstallerTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить `HelperInstaller.swift` и тесты.

---

### Task 4: ViewModels приложения (`AppViewModel`, `RoutingViewModel`, `MonitorViewModel`)

**Files:**
- Create: `Sources/MavlessokAppKit/ViewModels/AppViewModel.swift`
- Create: `Sources/MavlessokAppKit/ViewModels/RoutingViewModel.swift`
- Create: `Sources/MavlessokAppKit/ViewModels/MonitorViewModel.swift`
- Create: `Tests/MavlessokAppTests/ViewModelsTests.swift`

**Interfaces:**
- Consumes: `MavlessokCore`, `ProfileStore`, `HelperControlling`, `ExternalIPFetching`, `BypassPinging`, `RussiaPackManager`, `RuleSetManager`
- Produces:
  - `@MainActor @Observable final class RoutingViewModel` (история Undo/Redo на 50 шагов, многострочный парсинг доменов/Geo/процессов, 4 пресета, атомарное сохранение в `routing.json` *до* мутации памяти, вызов `onRulesChanged`)
  - `@MainActor @Observable final class MonitorViewModel` (опрос 1 раз/сек, фильтрация `:53` и `block`, группировка дубликатов по ключу `processName|host:port|routeName|rule|network`, счётчики `VPN: X | DIRECT: Y`, история процессов в рамках `sessionID`, первичная сортировка `regular > OS service` + 3-фазная вторичная сортировка)
  - `@MainActor @Observable final class AppViewModel` (защита по `revision`, старт `ExternalIP` и `Ping` при `ready` с проверкой актуальности `sessionID` и профиля, лог до 250 записей, `replace` при переключении профиля в `ready`/`degraded`, фоновое скачивание `RussiaPack`/`.srs`, триггер переустановки при несовпадении версии хелпера)

- [ ] **Step 1: Write the failing tests**
  - `RoutingViewModel`: Undo/Redo максимум 50 шагов, добавление 55 изменений сдвигает стек; многострочная вставка `"https://youtube.com/watch?v=1\nwww.github.com\ninvalid"` добавляет 2 нормализованных домена и сообщает об ошибке для 3-го; ошибка сохранения `routing.json` оставляет модель в прежнем состоянии.
  - `MonitorViewModel`: группировка 2 потоков с одинаковым ключом суммирует `upload`/`download` и сохраняет ранний `start`; `:53` и `block` отфильтровываются; сортировка ставит `Safari` выше `"Служба ОС"` во всех 3 режимах (`desc`, `asc`, `none`); смена `sessionID` сбрасывает накопленный список процессов.
  - `AppViewModel`: событие с `revision <= lastStatus.revision` отбрасывается; медленный `ExternalIP` для `sessionID = 1` игнорируется, если текущая `sessionID = 2`; лог ограничен 250 строками.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter ViewModelsTests` → FAIL.

- [ ] **Step 3: Implement `RoutingViewModel.swift`, `MonitorViewModel.swift`, `AppViewModel.swift`**
  - Обеспечить фоновую загрузку `RussiaPack` и `.srs` (при завершении скачивания `required` `.srs` вызывать `refresh` для применения `pending_rules`).

- [ ] **Step 4: Run test to verify it passes**
  - `swift test --filter ViewModelsTests` → PASS.

- [ ] **Step 5: Commit**
  - Закоммитить ViewModels и тесты.

---

### Task 5: Дизайн-система SwiftUI и экраны (`MainWindow`, `ConnectionMonitor`, модальные листы)

**Files:**
- Create: `Sources/MavlessokAppKit/Theme/MavlessokTheme.swift`
- Create: `Sources/MavlessokAppKit/Views/MainWindowView.swift`
- Create: `Sources/MavlessokAppKit/Views/RoutingSectionView.swift`
- Create: `Sources/MavlessokAppKit/Views/Sheets/ProfileEditorSheet.swift`
- Create: `Sources/MavlessokAppKit/Views/Sheets/BulkImportSheet.swift`
- Create: `Sources/MavlessokAppKit/Views/Sheets/ProcessPickerSheet.swift`
- Create: `Sources/MavlessokAppKit/Views/Sheets/HelperInstallSheet.swift`
- Create: `Sources/MavlessokAppKit/Views/ConnectionMonitorView.swift`

**Interfaces:**
- Consumes: `AppViewModel`, `RoutingViewModel`, `MonitorViewModel`, `ProcessDiscovering`
- Produces:
  - Все SwiftUI-экраны согласно `docs/04-ui-and-ux-spec.md` §1–3.

- [ ] **Step 1: Реализовать `MavlessokTheme.swift`**
  - Точные цвета из `docs/04` §1, модификаторы карточек, моноширинная типографика `tabular-nums`, пульсирующий индикатор для `ready` / `starting` / `degraded` / `stopping`.

- [ ] **Step 2: Реализовать `MainWindowView.swift` и `RoutingSectionView.swift`**
  - Шапка с `mavlessok`, адаптивным бейджем `TUN` (скрывается при ширине `< 415 pt`) и статус-пилюлей.
  - Блок профиля (`Picker`, `+`, редактировать, удалить с подтверждением), кнопки «Подключить»/«Отключить», сетка 2×2 информации о сессии (`Защищён`/`Нестабильно`, `Ваш IP`, `Сервер`, `Пинг` + `↻`).
  - Блок маршрутизации (`Глобально`/`Правила`, жёлтый баннер при 0 правил, 3 вкладки `Домены`/`Geo`/`Процессы`, 4 чекбокса Geo-пресетов, перехват многострочного `paste` в инпуте доменов, горячие клавиши `Cmd+Z` / `Cmd+Shift+Z` при отсутствии текстового фокуса).
  - Журнал событий (250 строк, `Экспорт` через `NSSavePanel`, `Очистить`) и подвал (версия, `Дебаг-логи`, `Монитор`, `Сброс сети` с подтверждением).

- [ ] **Step 3: Реализовать модальные листы и `ConnectionMonitorView.swift`**
  - `ProfileEditorSheet` (автоимя из `#remark`, живая ошибка валидации `ProfileParser`, блокировка сохранения при невалидном URL).
  - `BulkImportSheet` и `ProcessPickerSheet` (поиск, группы «Приложения» с иконками и «Фоновые процессы», скрытие уже добавленных).
  - `HelperInstallSheet` (установка/обновление/удаление `LaunchDaemon`).
  - `ConnectionMonitorView` (`VPN: X | DIRECT: Y`, баннер состояния, фильтры, 3-фазные кнопки сортировки, 3-строчные карточки с длительностью `12s / 3m 10s / 1h 05m`).

- [ ] **Step 4: Собрать таргет `swift build`**
  - `swift build` → Exit code 0, без ошибок компиляции и concurrency-предупреждений.

- [ ] **Step 5: Commit**
  - Закоммитить UI-слой и тему.

---

### Task 6: Menu Bar, жизненный цикл AppKit (`Cmd+W` vs `Cmd+Q`), сборка `Mavlessok.app` (`scripts/build-app.sh`)

**Files:**
- Create: `Sources/MavlessokApp/MavlessokApp.swift`
- Create: `Sources/MavlessokAppKit/AppLifecycleDelegate.swift`
- Create: `scripts/build-app.sh`
- Create: `Tests/MavlessokAppTests/AppLifecycleTests.swift`

**Interfaces:**
- Consumes: `AppViewModel`, `MainWindowView`, `ConnectionMonitorView`, `assets/icon.icns`, `assets/vok_icon_new.svg`, `.cores/*`
- Produces:
  - Готовый исполняемый бандл `build/Mavlessok.app` со вшитым `Contents/Helpers/com.mavlessok.helper`, `Contents/Resources/{sing-box,xray,geosite.dat,geoip.dat,inside_base.lst,outside_base.lst,AppIcon.icns}` и `Info.plist`.

- [ ] **Step 1: Write the failing test (`AppLifecycleTests`)**
  - Проверить логику `AppQuitCoordinator`: если активна сессия (`starting` / `ready` / `degraded`), запрос завершения вызывает `disconnect()` и дожидается `disconnected` (или ограниченного таймаута при мёртвом хелпере) до подтверждения выхода; если `disconnected`, завершается немедленно.

- [ ] **Step 2: Run test to verify it fails**
  - `swift test --filter AppLifecycleTests` → FAIL.

- [ ] **Step 3: Implement `AppLifecycleDelegate.swift`, `MavlessokApp.swift` и `scripts/build-app.sh`**
  - `NSWindowDelegate` для главного окна: `windowShouldClose` скрывает окно (`orderOut(nil)`) без разрыва VPN; `applicationShouldHandleReopen` открывает окно при клике в Dock.
  - `NSStatusItem` / `MenuBarExtra` с динамической точкой фазы и меню (статус, выбор профиля, Подключить/Отключить, Открыть mavlessok, Монитор соединений, Сброс сети, Удалить/Установить помощник, Выход).
  - `scripts/build-app.sh`:
    - Проверка наличия `.cores/sing-box`, `.cores/xray`, `geosite.dat`, `geoip.dat`.
    - `swift build -c release` для `MavlessokHelper` и `MavlessokApp`.
    - Сборка `build/Mavlessok.app` с `Info.plist`, ресурсами, `icon.icns`, подпись `codesign --force --sign "${MAVLESSOK_SIGN_IDENTITY:--}"` (сначала вложенные бинарники, затем `.app` bundle).

- [ ] **Step 4: Run tests & build `.app` bundle**
  - `swift test` → все 3 тестовых таргета (`MavlessokCoreTests`, `MavlessokHelperTests`, `MavlessokAppTests`) PASS.
  - `bash scripts/build-app.sh` → собранный `build/Mavlessok.app`, проверка `codesign --verify --deep --strict build/Mavlessok.app` проходит с кодом 0.

- [ ] **Step 5: Commit**
  - Закоммитить entrypoint, lifecycle, тесты и `scripts/build-app.sh`.

---

### Task 7: Tier 3 Live TUN Smoke-верификация на реальном Mac

**Files:**
- Modify (при обнаружении macOS-нюансов `auto_route` / IPv6 DNS): `Sources/MavlessokHelperKit/MacNetworkManager.swift` / `Sources/MavlessokCore/ConfigBuilders.swift`
- Create: `docs/superpowers/verification-report.md`

**Предварительное условие:** пользователь предоставляет тестовую ссылку (`vless://` и/или `hy2://`) или локальный тестовый сервер; перед началом снимается эталонный снимок сети (`scutil --dns`, `networksetup -getdnsservers`, `ifconfig`). При первых прогонах используется защитный флаг `--auto-stop-seconds 30`.

- [ ] **Step 1: Проверка установки и удаления хелпера**
  - Запуск `build/Mavlessok.app`, установка хелпера (один запрос пароля/Touch ID), проверка `root:wheel` на `/Library/PrivilegedHelperTools/com.mavlessok.helper`, `/Library/Application Support/com.mavlessok.helper/bin/` и `/Library/LaunchDaemons/com.mavlessok.helper.plist`.

- [ ] **Step 2: Smoke-подключение обоих ядер (без повторного пароля)**
  - Прогон `sing-box` (VLESS WS/TLS или Hysteria 2) и `xray` (VLESS Reality / XHTTP) до `ПОДКЛЮЧЕНО` (`verified_dns`).
  - **Проверка критичного macOS DNS-вопроса**: сравнение `scutil --dns` для `sing-box` `auto_route: true` vs `xray` на наличие утечек через вторичные интерфейсы или IPv6 RDNSS; при необходимости уточнение `MacNetworkManager`.
  - Проверка отображения внешнего IP, bypass-пинга, «Монитора соединений» (`Rule` vs `Global`, `outside.json` → `DIRECT`) и полного возврата `scutil --dns`/`networksetup`/`utun*` после «Отключить».

- [ ] **Step 3: Сон/пробуждение, смена сети и аварийный откат**
  - Смена Wi-Fi / сон (`pmset sleepnow` на 20+ с) → проверка `resume_or_stall` и возврата в `ПОДКЛЮЧЕНО`.
  - `sudo kill -9 <pid_ядра>` → статус `СБОЙ`, откат DNS, удаление `utun`.
  - `sudo launchctl kickstart -k system/com.mavlessok.helper` при активном VPN → восстановление DNS из `dns-restore.json` при рестарте хелпера.
  - Тест холодного старта без `inside.json`/`outside.json` и без интернета + экспорт диагностики на отсутствие утечки приватных данных.

- [ ] **Step 4: Зафиксировать отчёт и при необходимости выпустить финальный патч + коммит**
  - Записать результаты всех проверок (успех/найденные нюансы/исправления) в `docs/superpowers/verification-report.md`, пересобрать `build/Mavlessok.app` и повторно прогнать `swift test`.
