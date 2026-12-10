# 02. Маршрутизация, списки Geo и Russia Pack

Спецификация системы split tunneling из `vlessok` v1.2.9 (`routing.rs`, `rule_sets.rs`, `russia_pack.rs`, `config.rs`).

---

## 1. Модель данных `RoutingRules` и хранение

### 1.1. Структура
```json
{
  "routing_mode": "rule",
  "domains": [],
  "geo_rules": ["russia_pack"],
  "processes": []
}
```
- `routing_mode`: `"global"` или `"rule"`.
- **Дефолт при отсутствии `routing.json`**: `routing_mode = "rule"`, `domains = []`, `geo_rules = ["russia_pack"]`, `processes = []` — чтобы Russia Pack работал «из коробки».
- **Дефолт при десериализации без поля `routing_mode` в существующем JSON**: `"global"` (обратная совместимость).

### 1.2. Атомарное сохранение и защита от повреждения (`routing.json`)
- Файл хранится в каталоге данных приложения (на macOS: `~/Library/Application Support/mavlessok/routing.json`).
- **Чтение**: если файл не существует → вернуть `Default`. Если JSON повреждён или не проходит `validated()` → скопировать повреждённый файл в `routing.json.bak` и вернуть `Default`.
- **Запись**:
  1. Сериализовать в pretty JSON.
  2. Создать временный файл в той же директории (`NamedTempFile`), записать и вызвать `fsync`.
  3. Если `routing.json` уже существует — скопировать в `routing.json.bak`.
  4. Атомарно переименовать (`persist` / `rename`) временный файл поверх `routing.json`.
  5. **Важно**: обновлять `routing_rules` в памяти **только после** успешного сохранения на диск (см. урок аудита в документе 03).

---

## 2. Нормализация доменов (`normalize_domain`)

Алгоритм нормализации пользовательского ввода перед добавлением и сохранением:
1. `trim()` и перевод в нижний регистр (`lowercase`).
2. Снятие одного из префиксов: `"https://"`, `"http://"`, `"domain:"`, `"full:"`. Затем повторный проход по тем же префиксам на случай комбинации вроде `full:https://...`.
3. Снятие префикса `"www."`.
4. Обрезка всего, начиная с первого символа `'/'`, `'?'` или `'#'`.
5. Обрезка порта, начиная с первого `':'`.
6. Проверки:
   - строка не пустая;
   - содержит хотя бы одну точку `'.'` (строка без точки, например `"localhost"`, отклоняется);
   - каждый символ — ASCII буква/цифра, `'-'`, `'.'` или `'_'` (пробелы и прочие символы отклоняются).
7. Проверка на дубликаты в `domains`.

Примеры из тестов `vlessok`:
- `"https://www.youtube.com/watch?v=abc"` → `"youtube.com"`
- `"domain:youtube.com"` / `"full:youtube.com"` → `"youtube.com"`
- `"https://login.microsoft.com:443/auth"` → `"login.microsoft.com"`
- `"youtube.com?utm=foo#section"` → `"youtube.com"`
- `"localhost"`, `"you tube.com"` → ошибка.

---

## 3. Порядок правил маршрутизации (Global vs Rule)

Порядок правил критичен и должен воспроизводиться идентично в обоих ядрах:

### Всегда применяются в ОБА режима (до пользовательских правил и `final`):
1. **Внутренний DNS-перехват и защита от петли**:
   - перехват `session-dns` (`hijack-dns` / `dns-out`);
   - сниффинг `http`, `tls`, `quic` (в `sing-box` в режиме `Rule`: `500ms` для порта `443`, `100ms` для остальных; в `Global` — `100ms` для всех; в `Xray`: `sniffing.routeOnly = true`);
   - трафик самих процессов `sing-box` / `xray` (`self/` в Xray) → `direct`;
   - порт `53` из `tun-in` → `hijack-dns` / `dns-out`;
   - адрес/домен самого VPN-сервера → `direct`;
   - приватные/локальные сети (`ip_is_private` в sing-box; в Xray явный список `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`, `::1/128`) → `direct`.
2. **Встроенные исключения и блокировка рекламы** *(применяются и в Global, и в Rule)*:
   - `domain_keyword: ["yandex", "metrika", "yastatic"]` → `direct`;
   - `geosite:category-ads-all` → `reject` / `block` (в sing-box — если файл `.srs` уже есть на диске; в Xray — всегда через `geosite.dat`);
   - `outside-pack` (`outside.json`) → `direct` (российские домены из outside-списка, чтобы не гонять их через VPN даже в Global).

> **Примечание о порядке процессов в `vlessok`:**
> - В Xray пользовательские процессы (и пресеты процессов) добавлены **перед** блоком `yandex/metrika/yastatic` и `ads/outside-pack`.
> - В sing-box пользовательские процессы тоже добавлены **перед** `yandex/metrika/yastatic` и `ads/outside-pack`.
> Сохраняй этот же порядок в `mavlessok`.

### В режиме `Global`:
- `final` = `proxy`.

### В режиме `Rule`:
3. **Процессы пользователя + процессы комбо-пресетов** → `proxy`.
4. **Домены пользователя** (`domain_suffix` в sing-box / `domain:...` в Xray) → `proxy`.
5. **Geo-правила и Russia Pack (`inside-pack`)** → `proxy`.
6. `final` = `direct`.

---

## 4. Пресеты Geo и валидация `GeoList`

### 4.1. Поддерживаемые пресеты
| Значение в `geo_rules` | Что делает в `Rule`-режиме |
| --- | --- |
| `russia_pack` | Подключает `inside.json` (`inside-pack`) в `proxy` (вместе с `outside.json` → `direct`, работающим всегда) |
| `telegram_combo` | Подключает `geosite:telegram` + процессы Telegram в `proxy` |
| `discord_combo` | Подключает `geosite:discord` + процессы Discord в `proxy` |
| `geosite:google` | Стандартный GeoSite-набор Google |

### 4.2. Валидация произвольных Geo-правил
Принимаются строки формата `<kind>:<name>`, где:
- `kind` ∈ `{"geosite", "geoip"}`;
- `name`: длина `1..80`, первый символ — ASCII буква или цифра, остальные — `a-z`, `0-9`, `'-'`, `'_'`, `'@'`, `'.'`.
- Значение приводится к `trim().lowercase()`.
- Итоговый тег: `{kind}-{name}` (например, `geosite-netflix`, `geoip-ru`).

### 4.3. Дедупликация тегов (`RuleSets`)
Реестр `rule_set` для `sing-box` обязан индексироваться по **итоговому тегу** (`BTreeMap` / `Dictionary`):
- Если пользователь включил одновременно `telegram_combo` и вручную добавил `geosite:telegram` (или `geosite:category-ads-all`), в `route.rule_set` тег `geosite-telegram` (или `geosite-category-ads-all`) должен попасть **ровно один раз**!
- Если под одним тегом пытаются зарегистрировать разный конфиг (конфликт источников) — возвращать явную ошибку до запуска ядра.
- В массиве `rule_set` у `route.rules` теги также не должны дублироваться.

---

## 5. Политика обязательных/дополнительных списков `.srs` (для `sing-box`)

На `sing-box` списки GeoSite/GeoIP загружаются в виде бинарных файлов `.srs` с GitHub:
- URL: `https://raw.githubusercontent.com/SagerNet/sing-{kind}/rule-set/{tag}.srs`
- Локальный путь кэша: `<app_data_dir>/geo-v1.13/{tag}.srs`
- Срок свежести (TTL): **24 часа** по `mtime` файла.
- Лимит размера скачивания: **32 МиБ**, таймаут HTTP-запроса: **10 секунд**.
- **Обязательная валидация перед заменой кэша**: скачанный во временный файл `.srs` прогоняется через `sing-box rule-set decompile <candidate> --output <tmp>`. Только при exit code `0` происходит `fsync` + атомарная замена рабочего `.srs`. Битый/обрезанный файл никогда не перезапишет валидный кэш.

### Разделение на обязательные и дополнительные:
- **Дополнительные (`optional`)**: `geosite-category-ads-all`, а также Geo-части `telegram_combo` и `discord_combo`.
  - Если их `.srs` ещё нет на диске: **подключение НЕ блокируется** (для Telegram/Discord сработают правила по процессам, UI получает статус `optional_rule_sets`), а загрузка идёт в фоне.
- **Обязательные (`required`)**: все явно добавленные пользователем `geosite:*` и `geoip:*` в режиме `Rule` (кроме комбо-пресетов).
  - При первичном подключении, если обязательный `.srs` отсутствует на диске: запустить фоновое скачивание и вернуть пользователю понятную ошибку с перечислением недостающих тегов.
  - При **живом редактировании правил** во время уже активной `sing-box`-сессии (`refresh`): пока обязательный список не скачался, текущая рабочая сессия **не рвётся**, пользователю отправляется уведомление `"Новые правила ожидают списки: ..."`, а новые правила сохраняются в `pending_rules` и автоматически применяются сразу после завершения скачивания (либо на ближайшем тике).
  - Для **Xray** ожидание `.srs` не требуется — он читает встроенные `geosite.dat` и `geoip.dat` напрямую.

---

## 6. Механизм Russia Pack

Russia Pack обеспечивает работу российских и зарубежных ресурсов «из коробки», даже если при первом холодном старте нет доступа к GitHub:
- **Встроенная база**: файлы [`assets/inside_base.lst`](../assets/inside_base.lst) (1 184 домена) и [`assets/outside_base.lst`](../assets/outside_base.lst) (39 доменов) вшиваются в приложение.
- **Файлы на диске**: `<app_data_dir>/inside.json` и `<app_data_dir>/outside.json` в формате sing-box rule-set source:
  ```json
  {
    "version": 1,
    "rules": [
      {
        "domain_suffix": ["..."]
      }
    ]
  }
  ```
  (Этот же JSON парсит генератор Xray в `load_domains`, преобразуя каждый элемент в `"domain:<host>"`.)
- **Upstream URLs**:
  - `inside.json`: `https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst`
  - `outside.json`: `https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst`
- **Жизненный цикл**:
  1. При старте приложения и перед каждым запуском сессии вызывается `ensure_base()`: если `inside.json` или `outside.json` отсутствуют или не проходят структурную проверку (`version == 1`, `rules.len() == 1`, непустой `domain_suffix`, все домены валидны), файл атомарно генерируется из встроенной базы.
  2. В фоне (`ensure_russia_pack_files()`) скачиваются свежие `.lst` с таймаутом 10 секунд.
  3. Парсинг `.lst`: обрезать пробелы, игнорировать пустые строки и `#`-комментарии, исключать домены, оканчивающиеся на `.ua`.
  4. Валидация домена: длина ≤ 253, каждый label между точками не пустой, длина ≤ 63, символы `[a-zA-Z0-9_-]`.
  5. Если удалённый список пуст или содержит хотя бы один битый домен — обновление отклоняется, существующий кэш на диске **не трогается**.
  6. Валидный удалённый список объединяется со встроенной базой (`BTreeSet` — сортировка и дедупликация) и атомарно записывается через временный файл + `fsync` + `rename`.

---

## 7. Адаптация правил по процессам для macOS

На Windows правила процессов проверялись на окончание `.exe` и использовали `telegram.exe`, `Telegram.exe`, `tg.exe`, `tdata.exe`, `discord.exe`, `Discord.exe`, `Update.exe`.

На **macOS**:
1. В `RoutingRules.add_process` **убрать** проверку `.ends_with(".exe")`. Разрешать непустое имя процесса/исполняемого файла (без управляющих символов и `/`, либо нормализованное имя бинарника из `.app/Contents/MacOS/<Executable>`).
2. В комбо-пресетах использовать macOS-имена процессов:
   - `telegram_combo`: `["Telegram", "Telegram Lite"]` (уточнить фактическое имя бинарника запущенного Telegram Desktop на Mac — например, `Telegram`).
   - `discord_combo`: `["Discord", "Discord Helper", "Discord Helper (Renderer)", "Discord Helper (GPU)", "Discord Helper (Plugin)"]` (плюс проверка по `process_name` / `process_path` в `sing-box`).
3. **Критичная проверка при старте разработки на Mac**: проверить с реальным `xray` 26.11.9 на macOS (`xray -test`), поддерживается ли правило `"process"` в `routing.rules` на `darwin` и сопоставляет ли оно имя бинарника или путь (см. `05-macos-architecture-blueprint.md` и `06-testing-and-verification-plan.md`).
