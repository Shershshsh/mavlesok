# 06. План тестирования и верификации на Mac

Этот план спроектирован так, чтобы Antigravity прямо на твоём Mac мог автоматически проверять 95% логики и конфигов без ручных кликов (`swift test`), а оставшиеся 5% (живой `utun` и смена системного маршрута) безопасно проходились короткими smoke-сценариями.

---

## Уровень 1 — Быстрые чистые Unit-тесты (`swift test`, без root и сети)

Все тесты должны выполняться мгновенно и детерминированно. Обязательный порт всех проверок из `vlessok` v1.2.9 + macOS-специфичные парсеры:

### 1.1. Парсинг URL и валидация (`ProfileParser`)
1. `test_valid_vless_url_parses_ok` — Reality TCP + `flow=xtls-rprx-vision` → Xray.
2. `test_vless_xhttp_parses_to_xray_native` — XHTTP + Reality → Xray.
3. `test_vless_xhttp_tls_mode` — XHTTP + TLS + `mode=stream-up` → Xray.
4. `test_vless_splithttp` — `type=splithttp` → Xray с `network: "xhttp"`.
5. `test_vless_ws_and_grpc` — WS (TLS) и gRPC (TLS) → sing-box.
6. `test_ipv6_server_parses` — `[2606:4700:4700::1111]:443` Reality → Xray с `/128`.
7. `test_vless_reality_without_type_and_without_flow` — отсутствие `type` и `flow` → `network: "tcp"`, ключа `flow` нет.
8. `test_vless_grpc_reality_uses_xray` — gRPC + Reality + `mode=multi` + `authority` + `flow` в URL → Xray, `flow` принудительно опущен.
9. `test_vless_reality_missing_pbk_returns_error` — ошибка импорта.
10. `test_vless_tls_tcp_stays_singbox_only` — обычный VLESS TCP+TLS → sing-box.
11. `test_xhttp_insecure_without_pcs_returns_error` — отказ при `insecure=1` без `pcs`.
12. `test_xhttp_security_none_public_ip_returns_error` — отказ для `1.2.3.4`, но разрешено для `127.0.0.1` / `localhost`.
13. `test_xhttp_extra_and_alpn` — парсинг JSON-объекта `extra` и списка `alpn` (и отказ при не-объекте в `extra`).
14. `test_digit_prefixed_domain_is_not_treated_as_ip` — `1vpn.example.com` не превращается в `/32`.
15. `test_invalid_uuid_returns_error` — длина, позиции дефисов, hex-символы.
16. `test_hysteria2_parses_ok` — `obfs=salamander`, `obfs-password`, `upmbps`, `downmbps`.
17. `test_hy2_short_scheme_parses_ok` — `hy2://`.
18. `test_hy2_percent_encoded_and_default_port` — декодирование `%20`, `%21`, дефолт порт `443`.
19. `test_hy2_preserves_auth_and_rejects_bad_ports` — `de%3Amo:fix%40ture` → `"de:mo:fix@ture"`; отказ для `443,0`, `443,`, `65536`, `6000-5000`, битого `%FF`.
20. `test_hy2_pin_is_rejected_at_import` — отказ при наличии `pinSHA256` / `pin_sha256`.
21. `test_hy2_port_hopping_authority_and_mport` — проверка `server_ports` (`443:443`, `20000:30000`) и отсутствия `server_port`.
22. `test_hysteria1_parses_ok` — `hysteria://`, `auth_str`, `up_mbps`/`down_mbps`.

### 1.2. Маршрутизация, Russia Pack и дедупликация (`RoutingRules` / `RuleSets`)
23. `test_normalize_domain` и `test_invalid_domains` — все кейсы из `routing.rs`.
24. `test_custom_routing_rules` — домены, процессы (macOS-имена без `.exe`), пресеты `telegram_combo`/`discord_combo`.
25. `test_session_config_deduplicates_presets_and_manual_lists` — пересечение `telegram_combo` + `geosite:telegram`, `discord_combo` + `geosite:discord`, `geosite:category-ads-all` не дублирует теги в `route.rule_set`.
26. `test_xray_dns_fallback_structure` — наличие всех 6 DNS-серверов (`dns-probe`, `dns-probe-fallback`, `dns-local`, `dns-local-fallback`, `dns-remote`, `dns-remote-fallback`) и правил маршрутизации к ним.
27. `test_russia_pack_base_and_ua_filter` — генерация `inside.json`/`outside.json` из встроенной базы, фильтрация `.ua`, сохранение кэша при ошибке удалённого списка.

### 1.3. Сигналы ядер, логи, IP/MTU и macOS-парсеры
28. `reads_the_start_signal_with_and_without_terminal_colors` (`sing-box` с ANSI `\x1b[36mINFO\x1b[0m` и без).
29. `reads_start_and_route_signals` (`xray` start, `[tun] failed to update interface`, `[tun] update interface`, `Failed to start`).
30. `parses_tun_access_log_for_monitor` (фильтрация `:53` и `dns-out`, `-> proxy` как `rule`, `>> direct` как `default`, IPv6 в скобках).
31. `computes_tun_mtu_with_overhead_and_bounds` (`1500→1400`, `1492→1392`, `1480→1380`, `1400→1300`, `1300→1280`, `9000→1420`, `0→1400`, `nil→1400`).
32. `parses_only_valid_external_ips` (валидный IPv4/IPv6 с переносами строк vs HTML-страница `<!DOCTYPE html>...`).
33. `prunes_old_debug_and_legacy_timestamped_logs` (оставляет 6 самых свежих debug-файлов + `latest.log`).
34. **macOS-парсеры (фикстуры реального вывода macOS)**:
    - парсинг `route -n get default` → имя интерфейса (`en0`);
    - парсинг `ifconfig <iface>` → `mtu` и `inet` IPv4;
    - поиск свободного `utun<N>` из списка интерфейсов `utun0..utunN`;
    - парсинг `networksetup -listnetworkserviceorder` + `-getdnsservers` (включая ответ `"There aren't any DNS Servers set..."`);
    - парсинг BSD `ping` (`64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=14.321 ms` → `15` или `14` мс, `< 1 ms` → `1` мс, `Request timeout` → `nil`).

---

## Уровень 2 — Интеграционные тесты с реальными ядрами и сокетом (`swift test`, без root)

Эти тесты **безопасно запускаются на обычном Mac без `sudo` и без изменения сети/DNS**:

1. **Валидация каждого сгенерированного конфига реальными бинарниками macOS**:
   - Прогнать **все** профильные тесты через `sing-box check -c <tmp>` и `xray -test -c <tmp>`!
   - Убедиться, что `sing-box rule-set compile` + дедупликация проходят проверку `sing-box check`.
   - **Критичный тест при переносе**: проверить с реальным macOS `xray -test`, принимает ли Xray 26.11.9 на `darwin` правило `"process": ["Telegram", "self/"]` в `routing.rules`. Если на Darwin Xray его отвергает или ограничивает, зафиксировать это сразу до написания UI!
2. **Тест сигналов запуска реальных ядер**:
   - Запустить реальный macOS `sing-box` с минимальным не-TUN конфигом (`direct` outbound) и убедиться, что за < 5 с приходит сигнал готовности и `stop()` чисто завершает процесс (`SIGTERM`).
   - Запустить реальный macOS `xray` с `socks-in` на эфемерном порту + `freedom` и убедиться, что за < 5 с приходит сигнал готовности и `stop()` чисто завершает процесс.
3. **Тест сниффинга TLS (`waits_for_delayed_https_name_before_routing`)**:
   - Порт из `singbox.rs`! Запустить реальный `sing-box` с `socks` inbound на локальном порту и двумя mock TCP-листенерами (`proxy` и `direct`), отправить ClientHello с задержкой `220ms`:
     - при `timeout: "100ms"` → соединение уходит в `direct`;
     - при `timeout: "500ms"` → соединение уходит в `proxy`.
4. **Тесты машины состояний сессии с фейковыми процессами (`FakeCore` на `/bin/sh`)**:
   - `delayed_tun_failure_never_changes_dns_and_retry_activates_once`: фейковый процесс спит 1 с (в тесте не обязательно 15 с), пишет `FATAL configure tun interface`, завершается с кодом 1 → убедиться, что функция изменения DNS была вызвана **0 раз**, временный JSON-конфиг удалён, статус стал `failed`; при повторной успешной попытке DNS применяется **ровно 1 раз**.
   - `cancelled_start_never_confirms_tun`: смена `epoch` во время ожидания готовности возвращает `START_CANCELLED`, не проверяет `utun` и не трогает DNS.
5. **Тест Unix-сокета IPC (`MavlessokHelper` в тестовом non-root режиме)**:
   - Поднять IPC-сервер на временном сокете `/tmp/mavlessok-test-<pid>.sock`, проверить `hello`, `status`, передачу `RoutingRules` и проверку UID пира через `LOCAL_PEERCRED`.
6. **Тест `NSWorkspace` и извлечения иконок**:
   - Проверить получение списка запущенных приложений и конвертацию иконки хотя бы одного активного процесса (например, `Finder`) в `NSImage` / PNG без ошибок.

---

## Уровень 3 — Живые TUN Smoke-тесты на реальном Mac (с защитой сети)

Перед первым запуском живых TUN-тестов на основном Mac **рекомендуется добавить в `MavlessokHelper` флаг/режим страховки `--auto-stop-seconds <N>`** (например, 30 секунд для CLI/автотеста): если что-то пойдёт не так и сеть/связь оборвётся, хелпер сам через 30 секунд остановит ядро и откатит DNS в исходное состояние!

### Чек-лист перед релизом / для проверки на Mac:

1. **Установка и удаление хелпера**:
   - Снимок до: `scutil --dns`, `networksetup -getdnsservers Wi-Fi`, `ifconfig` (`utun*`).
   - Установка хелпера из GUI → запрос пароля/Touch ID ровно 1 раз. Проверить наличие `/Library/PrivilegedHelperTools/com.mavlessok.helper` и `/Library/LaunchDaemons/com.mavlessok.helper.plist` с правами `root:wheel`.
2. **Подключение всех типов ядер без повторного пароля**:
   - VLESS Reality (Xray) → дождаться `ПОДКЛЮЧЕНО` (`verified_dns`).
   - VLESS XHTTP (Xray) → дождаться `ПОДКЛЮЧЕНО`.
   - VLESS WS / TLS (sing-box) → дождаться `ПОДКЛЮЧЕНО`.
   - Hysteria 2 (sing-box, включая port hopping при наличии узла) → дождаться `ПОДКЛЮЧЕНО`.
   - Проверить, что в приложении видны внешний IP (через VPN) и пинг сервера в обход `utun`.
   - После «Отключить» сравнить `scutil --dns`, `networksetup -getdnsservers` и `ifconfig` со снимком «до» — всё должно вернуться в исходное состояние, а созданный `utun<N>` — исчезнуть.
3. **Проверка DNS, утечек и Split Tunneling**:
   - В режиме `Глобально`: внешний IP = IP VPN-сервера, DNS идёт через VPN, `outside.json` (например, ру-домены из списка) идёт `DIRECT` в «Мониторе соединений».
   - В режиме `Правила` (с `Russia Pack` и кастомным доменом): обычный сайт идёт `DIRECT`, домен из правил и процесс из правил (например, `curl` или браузер / Telegram) идут через `VPN` в «Мониторе соединений».
   - Проверка `MAVLESSOK_DNS_PROBE_NAME` с контролируемым доменом.
4. **Сон / Пробуждение и смена сети**:
   - На работающем подключении выключить/включить Wi-Fi или переключиться на другое подключение (Ethernet / iPhone Hotspot) → увидеть деградацию/перепроверку DNS и не более одного `recovery_restart`, затем возврат в `ПОДКЛЮЧЕНО`.
   - Отправить Mac в сон (`pmset sleepnow` или закрыть крышку) на 20+ секунд, разбудить → проверить по логу `resume_or_stall` / `didWakeNotification`, восстановление `ПОДКЛЮЧЕНО` и успешный контрольный DNS-запрос.
5. **Аварийные сценарии и откат**:
   - Отмена подключения на этапе `starting`, занятый локальный порт, ошибочный URL при запуске → процесс ядра завершён, временный конфиг удалён, DNS не тронут (или чисто откачен).
   - `sudo kill -9 <pid_ядра>` при активном VPN → приложение переходит в `СБОЙ` (`core_exit`), откатывает DNS и освобождает `utun`.
   - `sudo launchctl kickstart -k system/com.mavlessok.helper` во время активного VPN (имитация падения хелпера) → при старте хелпер находит `dns-restore.json`, восстанавливает системный DNS, и следующее подключение снова проходит успешно.
6. **Холодный старт без сети и обновление списков**:
   - Удалить `inside.json`/`outside.json` и отключить интернет → запуск должен восстановить встроенную базу (`inside_base.lst` / `outside_base.lst`).
   - Включить интернет и добавить `geosite:netflix` во время активной `sing-box`-сессии → текущая сессия не падает, появляется сообщение об ожидании списка, после загрузки сессия автоматически обновляется.
7. **Экспорт диагностики и приватность**:
   - Нажать «Экспорт» → проверить JSON: есть UTC-время, `session_id`, `kind`, `dns_id`, `mode`, и **нет** адреса VPN-сервера, доменов пользователя, ссылок профилей и путей процессов.
