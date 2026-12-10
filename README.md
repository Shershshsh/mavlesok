# mavlessok — спецификация и архитектурный пакет для macOS

Этот пакет переносит всю актуальную инженерную логику Windows-клиента **`vlessok` v1.2.9** (коммит `0480c1a3eab6c2c0ff6e6c5763195e68d16fb4fb`) в формат полной документации и готового технического задания для создания нативного macOS-клиента **`mavlessok`** без переноса исходного кода под Windows.

---

## Зафиксированные решения по платформе

| Параметр | Принятое решение | Обоснование |
| --- | --- | --- |
| Целевая ОС | **macOS 14+** (Sonoma / Sequoia), Apple Silicon (`arm64`) и Intel (`x86_64`) | Современный SwiftUI (`MenuBarExtra`, `Settings`, `Window`, `NWPathMonitor`) |
| UI и каркас | **Нативный SwiftUI + AppKit** (окно + иконка в Menu Bar) | Минимум памяти (~30–40 МБ), мгновенный старт, нативные контролы, `Keychain`, `NSWorkspace` |
| Модель привилегий | Непривилегированный GUI (`MavlessokApp`) + постоянный root `LaunchDaemon` (`MavlessokHelper`) через локальный Unix-сокет | Пароль/Touch ID спрашивается **один раз** при установке/обновлении хелпера; далее все подключения и смена правил проходят без ввода пароля |
| Подпись и публикация | **Без Apple Developer аккаунта** (ad-hoc `codesign --sign -`, локальная сборка / `.dmg`) | `NEPacketTunnelProvider` (NetworkExtension) не используется, так как без платного аккаунта и entitlements macOS его не запустит |
| Ядра туннелирования | Два нативных TUN-ядра без прослойки: **sing-box 1.13.21** (с `with_quic`, `with_clash_api`) и **Xray-core 26.11.9** (+ `geosite.dat`, `geoip.dat`) | Полный паритет с `vlessok` v1.2.9 по протоколам, маршрутизации и стабильности |
| Разработка и тесты | Локально на Mac (`swift test` + валидация реальными macOS-бинарниками `sing-box` и `xray`) | Автоматическая проверка парсеров, JSON-конфигов, сниффинга, IPC и системных парсеров без ручных кликов |

---

## Содержимое пакета

### Документация (`docs/`)

1. [`docs/01-protocols-and-configs.md`](docs/01-protocols-and-configs.md) — поддерживаемые схемы (`vless://`, `hy2://`, `hysteria2://`, `hysteria://`), матрица выбора ядра, правила валидации URL/портов/UUID/TLS/Reality, точные JSON-шаблоны конфигов **sing-box 1.13.21** и **Xray-core 26.11.9** (включая DNS-fallback v1.2.9), сигналы готовности ядер и парсер логов Xray.
2. [`docs/02-routing-and-rule-sets.md`](docs/02-routing-and-rule-sets.md) — модель `RoutingRules`, нормализация доменов, приоритеты правил в режимах `Global` и `Rule`, пресеты (`russia_pack`, `telegram_combo`, `discord_combo`, `geosite:google`), дедупликация тегов rule-set, политика обязательных/дополнительных списков `.srs` и механизм **Russia Pack**.
3. [`docs/03-session-lifecycle-and-reliability.md`](docs/03-session-lifecycle-and-reliability.md) — однопоточный актор управления сессией (`epoch`, `revision`, фазы и этапы), строгий порядок запуска и отката, активная DNS-проба (`DnsProbe`), реакция на смену маршрута и сон/пробуждение, расчёт MTU, пинг сервера в обход TUN, определение внешнего IP, логирование, экспорт диагностики и уроки аудита `vlessok`.
4. [`docs/04-ui-and-ux-spec.md`](docs/04-ui-and-ux-spec.md) — визуальная дизайн-система (палитра, статусы, типографика), экранные компоненты главного окна и «Монитора соединений», модальные окна, Undo/Redo, живое обновление сессии при правке правил и адаптация UX под macOS (Menu Bar, поведение закрытия/выхода, Keychain).
5. [`docs/05-macos-architecture-blueprint.md`](docs/05-macos-architecture-blueprint.md) — конкретная архитектура Swift-проекта (`MavlessokCore`, `MavlessokHelper`, `MavlessokApp`), таблица маппинга всех Windows-механизмов на macOS (`utun<N>`, `scutil`/`networksetup`, `IP_BOUND_IF`, `NSWorkspace`, `Keychain`, `NWPathMonitor`), спецификация IPC по Unix-сокету, установка `LaunchDaemon` и загрузка macOS-бинарников ядер.
6. [`docs/06-testing-and-verification-plan.md`](docs/06-testing-and-verification-plan.md) — 3-уровневый план тестирования для Antigravity на Mac: быстрые unit-тесты, интеграционные тесты с реальными `sing-box`/`xray` без root и безопасный чек-лист живых TUN smoke-тестов на реальном Mac.

### Справочные ресурсы (`assets/`)

- [`assets/inside_base.lst`](assets/inside_base.lst) — встроенный базовый список доменов Russia Pack для проксирования (`inside`, 1 184 домена).
- [`assets/outside_base.lst`](assets/outside_base.lst) — встроенный базовый список исключений Russia Pack для прямого трафика (`outside`, 39 доменов).
- [`assets/icon.icns`](assets/icon.icns) — иконка приложения для macOS `.app` bundle.
- [`assets/icon.png`](assets/icon.png) — растровая иконка приложения.
- [`assets/vok_icon_new.svg`](assets/vok_icon_new.svg) — векторная эмблема.

---

## Как начать на Mac (инструкция для Antigravity)

1. Распакуй архив в пустой рабочий каталог проекта `mavlessok` на Mac.
2. **Обязательно прочитай все шесть документов в `docs/` (`01` → `06`) целиком**, прежде чем проектировать структуру Swift-пакета, схему IPC или генерировать первый код.
3. Проверь окружение на Mac (`swift --version`, `xcodebuild -version`, архитектура `uname -m`: `arm64` или `x86_64`).
4. Скачай и проверь macOS-бинарники **sing-box 1.13.21** и **Xray-core 26.11.9** (+ `geosite.dat`, `geoip.dat`), как описано в [`docs/05-macos-architecture-blueprint.md`](docs/05-macos-architecture-blueprint.md).
5. В частности, при первых интеграционных тестах **сразу проверь через `xray -test` на macOS**, поддерживает ли Xray `26.11.9` на Darwin правила маршрутизации по полю `"process"` и в каком формате (имя процесса / путь), чтобы при необходимости учесть это в маппинге пресетов и UI.
6. Выстраивай разработку по этапам:
   - `MavlessokCore` (парсеры URL, генераторы конфигов, `RoutingRules`, `RussiaPack`, `RuleSets`, `DnsProbe`) + Tier 1 и Tier 2 тесты (`swift test`).
   - `MavlessokHelper` (Unix-сокет IPC, управление `CoreProcess`, `utun<N>`, журнал восстановления DNS на `scutil`/`networksetup`) + тесты IPC и `FakeCore`.
   - `MavlessokApp` (SwiftUI главное окно, окно «Монитор соединений», Menu Bar, Keychain, установщик `LaunchDaemon`).
   - Финальная прогонка Tier 3 smoke-тестов на реальном Mac (с защитным авто-таймером отката TUN при отладке).
