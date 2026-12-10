# mavlessok — Мастер-план реализации (macOS 14+, Swift 6.1 CLT)

> **Статус:** План готов к ревью. Никакой продуктовый код ещё не написан.

## Цель

Создать нативный macOS VPN-клиент **`mavlessok`** с полным паритетом логики `vlessok` v1.2.9 (коммит `0480c1a3eab6c2c0ff6e6c5763195e68d16fb4fb`) без переноса Windows-кода и без платного Apple Developer аккаунта: SwiftUI + Menu Bar приложение (`MavlessokApp`) + постоянный `LaunchDaemon` (`MavlessokHelper`) + нативные TUN-ядра **sing-box 1.13.21** и **Xray-core 26.11.9**.

## Зафиксированные факты локального окружения

Проверка этого Mac перед планированием выявила два критичных ограничения, определивших структуру сборки и тестов:

1. **Только Command Line Tools (без `Xcode.app`)**:
   - ОС: `macOS 26.5.1` (`arm64`), `SDK: MacOSX 15.5`, `Apple Swift 6.1.2`.
   - `xcodebuild` недоступен (`/Library/Developer/CommandLineTools` активен, `/Applications/Xcode*.app` отсутствует).
   - **Решение**: проект строится исключительно на **Swift Package Manager (`Package.swift`)**, без `.xcodeproj`. Сборка `.app` bundle, иконок, вшитых ядер/ресурсов и `codesign --force --sign -` выполняется скриптом `scripts/build-app.sh`.
2. **`Testing.framework` вместо `XCTest.framework`**:
   - В Command Line Tools присутствует `Testing.framework` (`import Testing`, `swift-testing`), а `XCTest.framework` отсутствует.
   - **Решение**: все тесты пишутся на **Swift Testing** (`@Suite`, `@Test`, `#expect`, `#require`) и запускаются командой `swift test`.
   - Чтобы не упираться в ограничения `@testable import` для `.executableTarget`, тестируемая логика хелпера и UI выносится в библиотеки `MavlessokHelperKit` и `MavlessokAppKit`, а исполняемые цели `MavlessokHelper` и `MavlessokApp` остаются тонкими `@main` обёртками.
3. **Ad-hoc подпись и macOS Keychain**:
   - Для бинарников без Apple Developer ID параметр `kSecUseDataProtectionKeychain: true` возвращает `errSecMissingEntitlement` (`-34018`).
   - **Решение**: использовать классический macOS Keychain API (`kSecClassGenericPassword` без Data Protection Keychain), явно обрабатывать `errSecItemNotFound`/`errSecAuthFailed`, а в `scripts/build-app.sh` поддержать опциональный локальный сертификат подписи (`MAVLESSOK_SIGN_IDENTITY`) с фолбэком на `-` (ad-hoc).

## Граф модулей Swift Package

```text
Package.swift (swift-tools-version: 6.1, .macOS(.v14), Swift 6 strict concurrency)
├── MavlessokCore (library)           ← чистая логика, парсеры, конфиги, IPC-контракт
├── MavlessokHelperKit (library)      ← SessionActor, CoreProcess, MacNetworkManager, UnixSocketServer
├── MavlessokHelper (executable)      ← тонкий @main бинарник LaunchDaemon (com.mavlessok.helper)
├── MavlessokAppKit (library)         ← KeychainStore, HelperClient, сервисы пинга/IP/процессов, SwiftUI ViewModels & Views
├── MavlessokApp (executable)         ← тонкий @main бинарник macOS GUI + MenuBarExtra
├── MavlessokCoreTests (testTarget)   ← Tier 1 unit + Tier 2 реальные sing-box/xray check & tls sniff
├── MavlessokHelperTests (testTarget) ← Tier 2 FakeCore + non-root Unix-сокет IPC + network rollback
└── MavlessokAppTests (testTarget)    ← Tier 1/2 ViewModel, Undo/Redo, Keychain mock, Monitor grouping
```

## Декомпозиция по подсистемным планам

Каждый план даёт самостоятельно собираемый и тестируемый результат:

1. [**План 01 — Bootstrap, Spike-проверки ядер и `MavlessokCore`**](./2026-12-11-01-mavlessok-core.md)
   - Распаковка `mavlessok-handoff.zip` в рабочий каталог, инициализация `git`, скачивание macOS-бинарников `sing-box 1.13.21` и `xray 26.11.9` (+ `geosite.dat`, `geoip.dat`) через `scripts/fetch-cores.sh`.
   - **Обязательный ранний Spike** (до кода Helper/UI): проверка через `xray -test` поддержки `"process"` (`["Telegram", "self/"]`) на Darwin, формата access-логов Xray и валидности эталонных JSON конфигов.
   - Полная реализация `MavlessokCore` + Tier 1 и Tier 2 тесты (`swift test`).
2. [**План 02 — `MavlessokHelper` (Privileged LaunchDaemon и SessionActor)**](./2026-12-11-02-mavlessok-helper.md)
   - Ротируемое логирование (`8 MiB`, `debug.enabled`), безопасный `posix_spawn` + process-group `SIGTERM`/`SIGKILL` с гарантированным удалением временных конфигов, управление `utun<N>` и `dns-restore.json` (`F_FULLFSYNC` + восстановление после краша), `SessionActor` с `epoch`/`revision`/`DnsProbe`/таймером страховки `--auto-stop-seconds`, NDJSON Unix-сокет сервер с проверкой `LOCAL_PEERCRED` и валидацией путей `data_dir`.
   - Полное покрытие тестами с `FakeCore` и non-root сокетом без `sudo`.
3. [**План 03 — `MavlessokApp`, упаковка `.app` и Tier 3 Live Smoke**](./2026-12-11-03-mavlessok-app-and-packaging.md)
   - `KeychainStore`, `HelperClient`, `HelperInstaller` (`osascript` установка/удаление `LaunchDaemon`), `BypassPingService` (`IP_BOUND_IF` + BSD `ping`), `ExternalIPService`, `ProcessDiscoveryService` (`NSWorkspace` + `libproc`), `NWPathMonitor` + `didWakeNotification`.
   - SwiftUI-интерфейс в палитре `vlessok` v1.2.9 (главное окно `460×660`, «Монитор соединений» `680×600`, Menu Bar, `Cmd+W` скрытие vs `Cmd+Q` чистый `disconnect`, Undo/Redo 50 шагов, массовый импорт и диспетчер процессов).
   - Сборка `Mavlessok.app` через `scripts/build-app.sh` и прохождение Tier 3 живого TUN smoke-чеклиста (включая проверку `scutil --dns` для `sing-box auto_route` и IPv6 DNS-утечек).
