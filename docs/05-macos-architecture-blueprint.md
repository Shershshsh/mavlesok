# 05. Архитектурный чертёж `mavlessok` для macOS (SwiftUI + LaunchDaemon)

Этот документ задаёт конкретную инженерную архитектуру нативного клиента под macOS без Apple Developer аккаунта, заменяя Windows-специфичный слой `vlessok` на идиоматичные механизмы macOS.

---

## 1. Общая схема компонентов

```mermaid
flowchart LR
    UI["MavlessokApp (User UID)\nSwiftUI + MenuBar + Keychain\nNWPathMonitor + NSWorkspace"]
    IPC["Unix Domain Socket\n/var/run/mavlessok/helper.sock\nNDJSON + LOCAL_PEERCRED/PID"]
    Helper["MavlessokHelper (root)\nLaunchDaemon\nSessionActor + DnsProbe + DNS Journal"]
    SB["sing-box 1.13.21\nutun<N> + Clash API"]
    XR["xray 26.11.9\nutun<N> + access log"]

    UI <-->|"Запросы и поток статусов"| IPC
    IPC <--> Helper
    Helper -->|"spawn / SIGTERM / SIGKILL"| SB
    Helper -->|"spawn / SIGTERM / SIGKILL"| XR
```

**Принцип разделения ответственности:**
- **`MavlessokApp`** всегда работает от обычного пользователя. Хранит профили (Keychain), правила (`routing.json`), кэш Geo/Russia Pack (`~/Library/Application Support/mavlessok/`), отображает UI и Menu Bar, замеряет внешний IP и пинг, отслеживает `NWPathMonitor` и сон/пробуждение (`NSWorkspace.didWakeNotification`).
- **`MavlessokHelper`** работает как системный `LaunchDaemon` от `root`. Единственный владелец активной сессии: запускает и останавливает `sing-box`/`xray` с правами на создание `utun<N>`, модифицирует системный DNS через `networksetup`/`scutil`, ведёт crash-журнал отката DNS и проверяет `DnsProbe`.

---

## 2. Структура проекта (Swift Package / Xcode)

Рекомендуемая модульная раскладка (Swift 5.10+ / macOS 14+):

1. **`MavlessokCore`** (чистая Swift-библиотека, используется и App, и Helper, и `swift test`):
   - `ProfileParser` — разбор `vless://`, `hy2://`, `hysteria2://`, `hysteria://`, нормализация port hopping, валидация UUID и параметров.
   - `SingBoxConfigBuilder` & `XrayConfigBuilder` — генерация JSON-конфигов с точными правилами v1.2.9.
   - `RoutingRules` & `DomainNormalizer` — модель, валидация, атомарное сохранение `routing.json` + `.bak`.
   - `RussiaPackManager` & `RuleSetManager` — встроенные списки + фоновое обновление + валидация `.srs`.
   - `DnsProbePacket` — сборка и разбор сырых DNS A-пакетов.
   - `CoreLogObserver` — парсинг сигналов готовности/ошибок/маршрутов `sing-box` и `xray`, парсер access-логов Xray.
   - `SystemNetworkParsers` — чистые парсеры вывода `route -n get default`, `ifconfig`, `scutil --dns`, BSD `ping`.
   - `IPCProtocol` — `Codable` структуры запросов/ответов/событий для Unix-сокета.
2. **`MavlessokHelper`** (консольный бинарник для `/Library/PrivilegedHelperTools/com.mavlessok.helper`):
   - `UnixSocketServer` + проверка прав клиента (`LOCAL_PEERCRED` / `LOCAL_PEERPID`).
   - `SessionActor` (аналог `SessionService` + `Worker` в `session.rs`).
   - `CoreProcess` (POSIX `spawn`, `setpgid`, `SIGTERM` → 2.5 с → `SIGKILL`, удаление временного конфига).
   - `MacNetworkManager` (поиск свободного `utun<N>`, MTU, системный DNS, `dns-restore.json`, flush cache).
   - `RollingLogger` (ротация 8 МиБ, `debug.enabled`).
3. **`MavlessokApp`** (`.app` bundle):
   - Вшивает внутрь `Contents/Resources/` (или `Contents/Helpers/`):
     - `com.mavlessok.helper`
     - `sing-box`, `xray`, `geosite.dat`, `geoip.dat`
     - `inside_base.lst`, `outside_base.lst`
   - SwiftUI-окна (главное окно, «Монитор соединений», лист установки/удаления хелпера, профили, массовый импорт, выбор процесса).
   - `MenuBarExtra` / `NSStatusItem`.
   - `KeychainStore`, `HelperInstaller`, `BypassPingService` (`IP_BOUND_IF`), `ExternalIPService`, `ProcessDiscoveryService`.

---

## 3. Таблица замены Windows-механизмов на macOS

| Механизм в `vlessok` (Windows) | Реализация в `mavlessok` (macOS) | Важные нюансы |
| --- | --- | --- |
| UAC-манифест `requireAdministrator` + `relaunch_as_admin` | Установка `LaunchDaemon` один раз через `osascript -e 'do shell script "..." with administrator privileges'` | Не требует Apple Developer ID и работает с ad-hoc подписью; нужно также предусмотреть кнопку обновления и полного удаления (`launchctl bootout` + удаление plist/бинарника) |
| `wintun.dll` + `vlessok-tun` + `pnputil /remove-device` | Системный `utun<N>` (например, сканировать свободный номер `utun99..utun199` через `ifconfig` до старта) | На macOS ядро ОС удаляет `utun<N>` автоматически при закрытии файлового дескриптора процессом ядра. Проверка отсутствия `utun<N>` после `stop()` обязательна |
| `DisableSmartNameResolution` / `DisableParallelAandAAAA` в реестре | `scutil` + `networksetup -getdnsservers` / `-setdnsservers` для активного сетевого сервиса (Wi-Fi, Ethernet и т.д.) | **Критично:** Xray на macOS **не** прописывает системный DNS из поля `tun.dns`! См. раздел 4 ниже |
| `Clear-DnsClientCache` | `/usr/bin/dscacheutil -flushcache` + `/usr/bin/killall -HUP mDNSResponder` | Выполняется при `reset_network` и после восстановления DNS |
| `Get-NetRoute` + `Get-NetIPInterface` | `route -n get default` → `interface: en0`, далее `ifconfig en0` → `mtu` и `inet` IPv4, индекс через `if_nametoindex("en0")` | Исключать активный `utun` при определении физического маршрута |
| `IP_UNICAST_IF` + `ping.exe -n 1 -w 2000 -S <ip>` | `setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifIndex, ...)` + TCP connect; fallback `/sbin/ping -c 1 -t 2 -b <iface> <ip>` | У BSD `ping` на macOS флаг `-t 2` (секунды), `-b <iface>` (привязка к интерфейсу), время вида `time=14.321 ms` (float, округлять вверх с минимумом `1`) |
| `EnumWindows` + `System.Drawing.Icon` | `NSWorkspace.shared.runningApplications` (GUI-приложения `activationPolicy == .regular` + нативные `NSImage` иконки) + `ps`/`libproc` для фоновых процессов | Быстрее, безопаснее и без вызова сторонних скриптов |
| Правила процессов `.exe` | Имена/пути процессов macOS (`Telegram`, `Discord` и т.д.) без проверки `.exe` | Обязательно проверить на Mac поддержку `"process"` в Xray 26.11.9 на Darwin |
| Windows Job Objects + PowerShell `GenerateConsoleCtrlEvent` | Отдельная группа процессов (`setpgid`), мягкая остановка `kill(pid, SIGTERM)` (ожидание 2.5 с) → `SIGKILL`; `SIGTERM`/`SIGINT` хендлер в самом хелпере гарантирует `cleanup()` при остановке демона | Избегать остаточных дочерних процессов `sing-box`/`xray` и зависших настроек DNS при перезапуске/выходе |
| Потеря маршрута только из логов ядра + 15 с таймер | Сигналы логов ядра + 15 с таймер **плюс** `NWPathMonitor` и `NSWorkspace.didWakeNotification` | При пробуждении или смене Wi-Fi приложение отправляет хелперу `notify_network_change` для мгновенной DNS-пробы |
| Путь логов рядом с `.exe` (`logs/`), данные в `AppData\Local` | Строго стандартные каталоги macOS (в `.app` писать нельзя!) | App data: `~/Library/Application Support/mavlessok/`; App logs: `~/Library/Logs/mavlessok/`; Helper state: `/Library/Application Support/com.mavlessok.helper/`; Helper logs: `/Library/Logs/mavlessok-helper/` |
| Профили в `localStorage` | **macOS Keychain** (`kSecClassGenericPassword`) для секретных URL + UserDefaults/JSON для метаданных порядка и выбранного ID | Секреты (UUID, пароли Hysteria) не лежат открытым текстом в WebView-хранилище |

---

## 4. Критичный узел: управление DNS и `utun` на macOS

1. **Выбор свободного `utun<N>`**:
   - Перед запуском ядра хелпер получает список активных интерфейсов (`getifaddrs` / `ifconfig -l`), находит первый свободный `utun<N>` (например, начиная с `utun20` или `utun99`, чтобы не пересекаться со системными `utun0..utun4` от iCloud Private Relay / Back to My Mac / других VPN).
   - Подставляет это точное имя в конфиг `sing-box` (`inbounds[0].interface_name`) или `xray` (`inbounds[0].settings.name`).
2. **Системный DNS на macOS**:
   - В `vlessok` Xray задавал `settings.dns = ["172.28.240.2"]` и драйвер Wintun на Windows сам прописывал DNS интерфейсу; `sing-box` с `auto_route: true` на Windows тоже делал это сам.
   - На **macOS**:
     - Xray `tun` **не** настраивает системный DNS macOS (`scutil` / `networksetup`).
     - `sing-box` с `auto_route: true` на macOS может сам ставить DNS на системный сервис либо перехватывать UDP 53 через `hijack-dns`. При старте разработки на Mac необходимо проверить фактическое поведение `sing-box 1.13.21` с `auto_route: true` на macOS (смотреть `scutil --dns` до/во время/после подключения).
   - **Единый безопасный алгоритм хелпера для DNS**:
     1. Определить основной физический интерфейс из `route -n get default` (например, `en0`) и соответствующий ему Network Service через `networksetup -listnetworkserviceorder` (например, `"Wi-Fi"`, `"USB 10/100/1000 LAN"`).
     2. Прочитать текущие настроенные DNS-серверы этого сервиса через `networksetup -getdnsservers "<Service>"` (`"There aren't any DNS Servers set on Wi-Fi."` → значит было DHCP/`Empty`, иначе список IP).
     3. **Только после того как ядро сообщило о готовности и `utun<N>` появился**: записать исходное состояние `{ serviceName, originalDnsServers }` в `/Library/Application Support/com.mavlessok.helper/dns-restore.json` (атомарно + `fsync`).
     4. Если используется Xray (или если sing-box не прописал системный DNS сам) — выставить `networksetup -setdnsservers "<Service>" 172.28.240.2` (адрес из диапазона `172.28.240.1/30`). Примечание: для `sing-box` с `auto_route: true` проверить на реальном Mac, не конфликтует ли явная запись с его собственным механизмом (если `sing-box` уже ставит DNS сам, достаточно проверять/восстанавливать исходные серверы при аварийном выходе, сохранив их в `dns-restore.json` до старта `sing-box`).
     5. При `cleanup()` / старте хелпера после краша: восстановить каждый сервис из `dns-restore.json` (`networksetup -setdnsservers "<Service>" Empty` если было DHCP, либо исходный список IP), затем выполнить `dscacheutil -flushcache` и `killall -HUP mDNSResponder`.
3. **DNS-утечки / IPv6 на macOS**:
   - На macOS у многих провайдеров/роутеров есть локальный IPv6. В `vlessok` TUN настроен только под IPv4 (`172.28.240.1/30`), а DNS использует стратегию IPv4. При smoke-тестах на Mac нужно проверить через `scutil --dns`, что запросы не утекают мимо `utun` через вторичные интерфейсы или IPv6 DNS.

---

## 5. Спецификация IPC (Unix Domain Socket)

### 5.1. Транспорт и безопасность
- Сокет: `/var/run/mavlessok/helper.sock` (каталог `/var/run/mavlessok` создаётся хелпером с владельцем `root:wheel` и правами `0755`, сам сокет создаётся с правами `0666`).
- При каждом `accept()` хелпер проверяет учётные данные подключающегося процесса через `getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, ...)` / `LOCAL_PEERPID`:
  - `uid` подключившегося клиента должен совпадать с UID пользователя, установившего хелпер (сохраняется при установке в конфиге/plist) или с текущим консольным пользователем (`/dev/console`), **и** бинарник клиента по `PROC_PIDPATHINFO` желательно должен быть подписан тем же CDHash/командой (насколько позволяет ad-hoc) либо соответствовать ожидаемому пути. Чужой локальный пользователь на Mac подключиться не сможет.
- Протокол: **NDJSON** (по одному JSON-сообщению на строку `\n`):
  - Клиент открывает управляющее соединение (или два: командное request/response + подписное для push-событий `session-status` и `session-message`).
  - Каждое сообщение включает `id`, `type`, `payload`.

### 5.2. Набор команд IPC
| Команда App → Helper | Аргументы | Ответ / Эффект |
| --- | --- | --- |
| `hello` | `app_version`, `protocol_version` | `helper_version`, `core_versions`, текущий `Status` (если версии не совпадают — UI предлагает обновить хелпер) |
| `status` | — | Текущий `Status` (`session_id`, `revision`, `phase`, `stage`, `detail`) |
| `connect` | `url`, `rules`, `data_dir` (или список путей к `inside.json`/`outside.json`/`geo-v1.13`), `replace` | Запускает сессию (или заменяет при `replace: true`) |
| `refresh` | `rules`, `data_dir` | Переприменяет правила активной сессии или сохраняет в `pending_rules` |
| `disconnect` | — | Останавливает ядро, проверяет удаление `utun`, восстанавливает DNS |
| `reset_network` | — | Полный `stop` + очистка остаточного `dns-restore.json` + сброс DNS-кэша |
| `connections` | — | Снимок соединений (`ClashApi` или `XrayEvents`) |
| `diagnostics` | — | JSON последних 256 обезличенных событий |
| `notify_network_change` | `reason` (`wake` / `path_changed`) | Помечает `changed_route = true` и триггерит немедленную `DnsProbe` |
| `set_debug_logging` | `enabled` | Создаёт/удаляет маркер `debug.enabled` для хелпера |

**Push-события Helper → App:**
- `session_status` (`Status`)
- `session_message` (`String`)

> **Важный нюанс прав к файлам между App и Helper:** App живёт в `~/Library/Application Support/mavlessok/` (пользовательском каталоге), а Helper — от `root`. Вместо того чтобы Helper скачивал списки в пользовательский каталог с правами `root` (что сломает права для пользователя), **скачивание Russia Pack и `.srs` лучше делать в `MavlessokApp`**, а Helper передавать пути на чтение (или иметь отдельный общий каталог/кэш с чёткими правами, но чтение готовых валидированных файлов из `data_dir` пользователя — проще и безопаснее). При передаче путей в Helper обязательно проверять, что это безопасные пути внутри разрешённого каталога.

---

## 6. Установка хелпера и бинарников ядер на macOS

### 6.1. Установка / удаление `LaunchDaemon` без Apple Developer ID
Поскольку платного аккаунта нет, `SMAppService` с требованием жёсткой подписи и notarization может вести себя капризно при пересборках из Xcode/SwiftPM. Проверенный надёжный путь для локального персонального клиента:
- **Установка** (из GUI по кнопке с одним запросом пароля через `osascript ... with administrator privileges`):
  1. Скопировать `com.mavlessok.helper` в `/Library/PrivilegedHelperTools/com.mavlessok.helper` (`chown root:wheel`, `chmod 755`).
  2. Скопировать бинарники ядер и `.dat`-файлы в защищённый от записи обычным пользователем каталог `/Library/Application Support/com.mavlessok.helper/bin/` (`chown -R root:wheel`, `chmod 755` на бинарники, `644` на `.dat`) — **это важно для безопасности**, чтобы непривилегированный код не мог подменить бинарник, запускаемый от `root`!
  3. Записать `/Library/LaunchDaemons/com.mavlessok.helper.plist` (`KeepAlive` или `MachServices`/Unix socket активация + `RunAtLoad: true`, передав UID устанавливающего пользователя в аргументах/окружении), права `root:wheel` `644`.
  4. Загрузить службу: `launchctl bootstrap system /Library/LaunchDaemons/com.mavlessok.helper.plist` (с предварительным `bootout`, если обновляем старую версию).
- **Удаление** (кнопка в настройках/меню):
  - Сначала `disconnect`, затем одним запросом прав `launchctl bootout system/com.mavlessok.helper`, удалить `.plist`, `/Library/PrivilegedHelperTools/com.mavlessok.helper` и `/Library/Application Support/com.mavlessok.helper/`.

### 6.2. Скачивание macOS-бинарников ядер (точные версии)
Для создания скрипта аналогичного `scripts/check-release.ps1` на macOS (`scripts/fetch-cores.sh`):
- **`sing-box` 1.13.21**:
  - Apple Silicon: `https://github.com/SagerNet/sing-box/releases/download/v1.13.21/sing-box-1.13.21-darwin-arm64.tar.gz`
  - Intel: `https://github.com/SagerNet/sing-box/releases/download/v1.13.21/sing-box-1.13.21-darwin-amd64.tar.gz`
  - После распаковки проверить `./sing-box version` на наличие `1.13.21`, `with_quic` и `with_clash_api`.
- **`Xray-core` 26.11.9**:
  - Apple Silicon: `https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-macos-arm64-v8a.zip`
  - Intel: `https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-macos-64.zip`
  - Извлечь `xray`, `geosite.dat`, `geoip.dat` в один каталог; проверить `./xray version` на наличие `26.11.9`.
- Для локальных бинарников после копирования в `.app`:
  - `codesign --force --sign - <binary>` (ad-hoc подпись, особенно критично на Apple Silicon, где неподписанные или изменённые Mach-O бинарники убиваются ядром как `Code Signature Invalid`).
  - Если приложение или архив передавались через браузер/AirDrop с флагом карантина — снять через `xattr -cr Mavlessok.app`.
