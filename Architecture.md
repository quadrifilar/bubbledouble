# Архитектура приложения BubbleDouble (Windows): изоляция сетевого трафика через TUN + WFP + прокси/VPN

> Целевая техническая спецификация Windows-приложения. Учитывает опыт и разбор ошибок предыдущего проекта (архив `bubble.zip`), заменяя набор скриптов (`ProxyBridge` + `socks5-bridge.py` + PowerShell-брандмауэр + Планировщик задач) на единое системное приложение на **Go + Wails v2 + sing-box + WFP**.

---

## 1. Назначение и требования

Приложение строится для Windows 10/11 (x64) с поэтапной реализацией:

1. **Инвертированный подход (весь трафик через TUN):** весь сетевой трафик системы перехватывается на уровне сетевого интерфейса (`Wintun`), а не выборочно по именам процессов. Это автоматически закрывает helper-процессы, дочерние CLI-инструменты (`git`, `curl`, `node`, `python`, `language_server`) и обновления MSIX/Electron-приложений со сменой пути.
2. **Этап 1 (MVP) — весь трафик через купленный SOCKS5-прокси:**
   - Купленный SOCKS5 доступен напрямую с домашнего IP.
   - **Antigravity** жёстко привязан к купленному SOCKS5 (выше любых исключений); без здоровой цепочки сетевой доступ невозможен. Дополнительно: **Watchdog** завершает всё дерево процессов Antigravity при деградации/падении цепочки, а **Gatekeeper** не даёт запустить Antigravity при нездоровом состоянии.
   - Предусмотрены **точечные `direct`-исключения** (приложения/домены) с жёстким запретом добавлять туда Antigravity (и Telegram на этапе 2).
3. **Этап 2 — подписки VLESS (PaperVPN / Happ) и маршрутизация Telegram:**
   - Поддержка подписок формата PaperVPN / Happ (URL вида `https://...#PaperVPN`, парсинг `vless://` / JSON) с зашифрованным хранением.
   - Трафик **Telegram** направляется жёстко в VLESS/Xray (без fallback на SOCKS5 или `direct`).
   - Опциональные режимы: `detour` (подключение к купленному SOCKS5 поверх VLESS, если прокси недоступен с домашнего IP) и переключатель маршрута `final` («всё через SOCKS5» / «AI через SOCKS5, остальное через VLESS»).
4. **Статический fail-closed Kill-Switch:** нулевое окно утечки при падении любого компонента и при перезагрузке ОС до старта служб. Реализуется напрямую через **Windows Filtering Platform (WFP)** без поломки встроенных правил Windows Firewall.
5. **Надёжный откат и самодиагностика:** атомарное снятие WFP-фильтров и восстановление сети, проверка прокси *до* применения настроек, встроенная диагностика слоёв (`doctor`).

---

## 2. Технологический стек

| Слой | Технология / инструмент | Обоснование |
|---|---|---|
| **Системная служба (`bubbled-svc.exe`)** | **Go** (чистый Go, **без CGO**, `golang.org/x/sys/windows`) | Нативная Windows Service (`LocalSystem`), прямой доступ к Win32/WFP/DPAPI/Job Objects, кросс-компиляция `GOOS=windows GOARCH=amd64`, отсутствие утечек дескрипторов и рантайм-зависимостей. |
| **CLI и Gatekeeper (`bubbled-ctl.exe`)** | **Go** (без CGO) | Смена прокси одной командой с проверкой, `doctor`, запуск Antigravity через Gatekeeper, аварийный `emergency-reset`. |
| **Desktop UI и Tray (`bubbled-ui.exe`)** | **Wails v2** (Go + WebView2 + TypeScript/HTML/CSS) | Полноценное нативное окно настроек и системный трей под обычным пользователем (без UAC в повседневной работе); использует встроенный в Windows WebView2 (~15 МБ вместо ~150 МБ Electron). |
| **Ядро TUN и маршрутизации** | **`sing-box.exe`** + **`wintun.dll`** (WireGuard) | Единый TUN-адаптер (`auto_route`, `strict_route`), правила по процессам, нативный SOCKS5 и VLESS (Reality/Vision), встроенный DNS (`hijack-dns`, DoH), встроенный **Clash API** для мониторинга реальных маршрутов. Внешний бинарник обновляется независимо и не тянет GPLv3 в код приложения. |
| **Опциональный VLESS-адаптер (Этап 2)** | **`xray.exe`** (`xray-core`) | Подключается автоматически только если подписка использует транспорт, не поддерживаемый текущей версией `sing-box` (например, `xhttp`). |
| **Kill-Switch** | **Windows Filtering Platform (`fwpuclnt.dll`)** | Выделенный Sublayer + `FWPM_FILTER_FLAG_BOOTTIME`/`PERSISTENT`. Не трогает штатные правила Windows Firewall, атомарно создаётся и удаляется транзакцией. |
| **Хранение секретов** | **Windows DPAPI** (`CryptProtectData`, `LOCAL_MACHINE`) + ACL в `C:\ProgramData\BubbleDouble\` | Исключает пароли в аргументах CLI, логах, переменных окружения и проблемы с UTF-8 BOM. |
| **Установщик** | **Inno Setup** (или WiX MSI) | Регистрация службы с SCM Recovery (автоперезапуск при падении), настройка ACL, ярлык Gatekeeper, чистый Uninstall со снятием WFP Sublayer. |

От **`gost`**, **Python-скриптов**, **PowerShell 5.1**, **`.vbs`/`.cmd`-обёрток**, **Планировщика задач** и глобальных `HTTP_PROXY`/`HTTPS_PROXY` отказываемся полностью.

---

## 3. Схема потоков трафика

### Этап 1 (MVP)

```text
                      Все приложения Windows
                                │
                                ▼
                   TUN-адаптер sing-box (Wintun)
                     auto_route + strict_route
                     + hijack-dns (DoH через прокси)
                                │
          ┌─────────────────────┼─────────────────────┐
          │                     │                     │
     Antigravity          direct-исключения       остальные
  (process_name /         (разрешённые app/       (final; UDP:443
   process_path_regex)     домены; без AG)         QUIC → reject)
          │                     │                     │
          ▼                     ▼                     ▼
  локальный ретранслятор    direct               локальный ретранслятор
  внутри bubbled-svc       (физ. интерфейс)      внутри bubbled-svc
  127.0.0.1:<port>                               127.0.0.1:<port>
  (SOCKS5 + ретраи)                              (SOCKS5 + ретраи)
          │                                           │
          └─────────────────────┬─────────────────────┘
                                ▼
                   купленный SOCKS5-прокси
                   <PROXY_IP>:<PROXY_PORT>
                                │
                                ▼
                            интернет
```

### Этап 2 (добавление PaperVPN / VLESS и Telegram)

```text
                   TUN-адаптер sing-box (Wintun)
                                │
      ┌─────────────────────────┼─────────────────────────┐
      │                         │                         │
  Telegram *               Antigravity                остальные
      │                         │                         │
      ▼                         ▼                         ▼
  VLESS outbound        локальный ретранслятор      (режим: SOCKS5
  (нативный sing-box    127.0.0.1:<port>             или VLESS)
   или socks → xray)            │
      │                         ▼
      ▼                 купленный SOCKS5
  <VLESS_IP>:<port>     <PROXY_IP>:<port>
                        (опц. detour через VLESS)
```

**Порядок правил маршрутизации `sing-box` (критичен):**

1. `protocol: dns` (порт 53) → `hijack-dns` (встроенный резолвер `sing-box`, DoH/TCP поверх туннеля; отдельный bootstrap для `<PROXY_IP>`/`<VLESS_IP>`, если заданы доменом).
2. *(Этап 2)* Процессы Telegram → `vless-out` (жёстко, без fallback).
3. Процессы Antigravity → `proxy-relay-out` (жёстко, **до любых** доменных и `direct`-исключений).
4. `<PROXY_IP>/32` (и `<VLESS_IP>/32` на этапе 2) → `direct` (защита от петли маршрута).
5. Локальные сети (RFC1918, loopback) → `direct` (если разрешено настройкой LAN).
6. Пользовательские `direct`-исключения (приложения/домены) → `direct` (валидатор запрещает вносить туда процессы Antigravity/Telegram и широкие домены Google без привязки, если они задевают Antigravity).
7. `network: udp`, `port: 443` (QUIC) на ветке SOCKS5 → `reject` (предотвращает 10-секундные зависания Chromium/Electron из-за отсутствия `UDP ASSOCIATE` у купленного прокси).
8. `final` → `proxy-relay-out` (на этапе 2 — настраиваемо: `proxy-relay-out` или `vless-out`).

Никаких `urltest`/`fallback` между SOCKS5, VLESS и `direct`.

---

## 4. Архитектура компонентов и структура проекта

```text
bubbledouble/
├── cmd/
│   ├── bubbled-svc/      # Windows Service (LocalSystem): WFP, sing-box, relay, Watchdog, IPC
│   ├── bubbled-ctl/      # CLI: set-proxy, doctor, launch-antigravity, status, emergency-reset
│   └── bubbled-ui/       # Wails v2 GUI + системный трей (обычный пользователь)
├── internal/
│   ├── config/           # Типизированный конфиг, валидация инвариантов безопасности
│   ├── secrets/          # DPAPI (CRYPTPROTECT_LOCAL_MACHINE) + ACL в C:\ProgramData\BubbleDouble\
│   ├── wfp/              # WFP Sublayer, boot-time/persistent фильтры, транзакции, rollback
│   ├── bridge/           # Встроенный SOCKS5-ретранслятор с ретраями (+ опц. HTTP для doctor)
│   ├── singbox/          # Генератор sing-box.json, запуск в Windows Job Object, Clash API клиент
│   ├── watchdog/         # Активный зонд SOCKS5+TUN + контроль и завершение дерева процессов AG
│   ├── ipc/              # Named Pipe (\\.\pipe\bubbledouble) с DACL и JSON-RPC 2.0 API
│   ├── doctor/           # Проверка слоёв: SOCKS5, внешний IP, DNS-подмена, WFP, процессы
│   └── subscription/     # (Этап 2) Загрузчик и парсер подписок PaperVPN / VLESS (base64/JSON)
├── frontend/             # UI для Wails v2 (TypeScript + минимальный фреймворк, напр. Svelte/React)
├── installer/            # Inno Setup (.iss), скрипты установки службы и аварийного отката
└── docs/                 # Чек-лист приёмки на чистой Windows VM
```

### Детали ключевых модулей

1. **Встроенный ретранслятор (`internal/bridge`) вместо `gost` и `socks5-bridge.py`:**
   - Слушает только `127.0.0.1:<ephemeral/1080>` (SOCKS5 без авторизации для локального `sing-box`) и опционально `127.0.0.1:3128` (HTTP для диагностики).
   - Подключается к купленному SOCKS5 с логином/паролем из памяти (расшифрованы через DPAPI), делает экспоненциальные ретраи (например, 3 попытки: `200ms / 600ms / 1200ms`) при вспышках `Connection refused`, но **мгновенно** фейлит без ретраев при отклонении авторизации.
   - Таймаут только на рукопожатие (`20s`), без idle-таймаута на уже открытые потоки (критично для SSE-стриминга AI-ответов), гарантированное `Close()` обоих сокетов в `defer`.
   - Поведение при отказе — строго fail-closed (ошибка SOCKS5 `rep=1`, никакого `direct`).

2. **Управление `sing-box.exe` (`internal/singbox`):**
   - `sing-box.exe` (и `xray.exe` на этапе 2) запускается службой внутри **Windows Job Object** с флагом `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: при любом падении `bubbled-svc.exe` ядро ОС мгновенно завершает дочерние процессы.
   - Конфиг `sing-box.json` генерируется динамически в `C:\ProgramData\BubbleDouble\runtime\sing-box.json` (секреты прокси туда **не попадают** — они живут только в `internal/bridge`).
   - Включён локальный **Clash API** (`127.0.0.1:9090` с random bearer-токеном): UI и `doctor` получают реальную картину маршрутизации и активных соединений отсюда, а не из `Get-NetTCPConnection`.
   - Единственный TUN-клиент в системе: при старте `doctor` проверяет отсутствие конфликтующих TUN-адаптеров (`Happ`, `Tailscale`, `WireGuard` и т.п.) и предупреждает пользователя.

3. **Watchdog и Gatekeeper (`internal/watchdog`, `bubbled-ctl`):**
   - Каждые 1–2 секунды служба выполняет:
     1. проверку живого процесса `sing-box.exe` и активного TUN-интерфейса Wintun;
     2. проверку активного WFP Sublayer;
     3. полноценное **SOCKS5-рукопожатие с авторизацией + пробный `CONNECT`** через ретранслятор (TCP-пинга недостаточно — порт может быть открыт при отклонённом пароле).
   - При отказе: статус переходит в `UNHEALTHY`, Watchdog находит и завершает **всё дерево процессов Antigravity** (по `process_name` / `process_path_regex` + родительским PID, включая helper-процессы и `language_server`).
   - **Gatekeeper (`bubbled-ctl launch-antigravity`):** ярлык Antigravity указывает на лаунчер; он запрашивает статус службы по Named Pipe, при `HEALTHY` запускает Antigravity, при `UNHEALTHY` показывает уведомление с причиной и блокирует запуск.

4. **Межпроцессное взаимодействие (`internal/ipc`) и UI (`cmd/bubbled-ui`):**
   - Служба открывает Named Pipe `\\.\pipe\bubbledouble` с DACL (доступ на чтение статуса — текущему интерактивному пользователю; мутирующие операции — смена прокси, правка исключений, отключение Kill-Switch — требуют подтверждения прав администратора / UAC-helper).
   - **Wails v2 GUI** даёт:
     - иконку в системном трее (зелёный / жёлтый / красный) и уведомления при сбое прокси или срабатывании Watchdog;
     - смену прокси одной строкой `user:pass@ip:port` с **обязательной предварительной проверкой** до изменения файлов и WFP;
     - редактор `direct`-исключений (с защитой от добавления Antigravity/Telegram);
     - вкладку **«Диагностика»** (запуск `doctor`: тест SOCKS5, внешний IP, сравнение системного DNS и DoH, статус WFP, активные соединения из Clash API);
     - просмотрщик логов (без секретов) и кнопку «Откат / отключить изоляцию» (через UAC).

---

## 5. Kill-Switch на базе Windows Filtering Platform (WFP)

Вместо хрупкой модификации профилей Windows Firewall через PowerShell (`Set-NetFirewallProfile` / `netsh`) служба управляет собственным **WFP Sublayer** (`BUBBLEDOUBLE_SUBLAYER_GUID`) с максимальным приоритетом:

- **Слои:** `FWPM_LAYER_ALE_AUTH_CONNECT_V4`, `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (и при необходимости `ALE_AUTH_RECV_ACCEPT` для защиты от входящего обхода).
- **Режим стойкости:**
  - `FWPM_FILTER_FLAG_BOOTTIME` — блокирует весь неразрешённый исходящий трафик **на этапе загрузки Windows до старта служб**;
  - `FWPM_FILTER_FLAG_PERSISTENT` — сохраняет default-deny правила даже если `bubbled-svc.exe` упал или остановлен без штатного отката.
- **Правила внутри Sublayer (от высокого веса к низкому):**
  1. **ALLOW:** Loopback (`127.0.0.0/8`, `::1`).
  2. **ALLOW:** Исходящий трафик на интерфейсе Wintun (по **LUID** адаптера, обновляется атомарно при поднятии TUN).
  3. **ALLOW:** `bubbled-svc.exe` (по `FwpmGetAppIdFromFileName0`) → `<PROXY_IP>:<PROXY_PORT>`, TCP (IPv4).
  4. *(Этап 2)* **ALLOW:** `sing-box.exe` (или `xray.exe` в варианте B) → `<VLESS_IP>:<VLESS_PORT>`, TCP (и UDP при необходимости звонков Telegram).
  5. **ALLOW (опционально):** `sing-box.exe` → физический интерфейс для `direct`-исключений (по умолчанию — запрещено, если список `direct`-исключений пуст; включается только при наличии настроенных исключений, с жёстким блоком на Antigravity).
  6. **ALLOW (опционально):** DHCP (`UDP 67/68`) и узкие правила LAN (`RFC1918`) для принтера/роутера/NAS.
  7. **BLOCK (явный, выше любых allow для DNS/IPv6):** `UDP/TCP 53` на не-TUN интерфейсах; весь IPv6 на физических интерфейсах (если IPv6 не туннелируется).
  8. **BLOCK (default-deny, минимальный вес в Sublayer):** всё остальное исходящее (`0.0.0.0/0`, `::/0`).
- **Атомарность и откат:**
  - Смена `<PROXY_IP>` выполняется внутри `FwpmTransactionBegin` / `FwpmTransactionCommit` — сначала добавляется новое allow-правило, затем удаляется старое (и только после успешной предпроверки прокси).
  - Штатное отключение или `bubbled-ctl emergency-reset` (от администратора) удаляет **все фильтры и Sublayer целиком** одной транзакцией, не оставляя «мусора» и не повреждая штатный Windows Firewall.

---

## 6. Поведение при отказах (fail-closed матрица)

| Сценарий отказа | Antigravity | Остальные (Этап 1) | Telegram (Этап 2) | Утечка домашнего IP |
|---|---|---|---|---|
| Купленный прокси упал / неверный пароль | Ошибки сети, Watchdog завершает дерево процессов | Ошибки сети (через ретранслятор) | Работает через VLESS | **Нет** |
| Падение `sing-box.exe` | Блокируется WFP + завершается Watchdog | Блокируются WFP default-deny | Блокируется WFP | **Нет** |
| Падение `bubbled-svc.exe` | Job Object убивает `sing-box`; WFP persistent-фильтры держат блок; SCM перезапускает службу | Блокируются WFP | Блокируется WFP | **Нет** |
| Перезагрузка до старта служб | Нет сети (`BOOTTIME` WFP) | Нет сети | Нет сети | **Нет** |
| Падение VLESS / `xray.exe` (Этап 2) | Работает через купленный SOCKS5 | Работают через SOCKS5 | Ошибки сети | **Нет** |
| Смена прокси на нерабочий | Отклоняется на этапе предпроверки; текущая рабочая цепочка не ломается | Работают без прерывания | Работает | **Нет** |

Администратор, умышленно удаливший WFP Sublayer или остановивший защиту через `emergency-reset`, выходит за рамки модели угроз.

---

## 7. Пути на диске, логи и уроки из `bubble.zip`

- **Бинарники:** `C:\Program Files\BubbleDouble\` (`bubbled-svc.exe`, `bubbled-ctl.exe`, `bubbled-ui.exe`, `core\sing-box.exe`, `core\wintun.dll`, опц. `core\xray.exe`).
- **Данные и логи:** `C:\ProgramData\BubbleDouble\` (ACL: только `SYSTEM` и `Administrators` на запись; чтение логов — `Users`):
  - `config.json` — несекретные настройки (исключения, списки процессов, режим маршрутизации);
  - `secrets.dpapi` — зашифрованные реквизиты прокси и (на этапе 2) URL/ключи подписки;
  - `runtime\sing-box.json` — автогенерируемый конфиг ядра (без паролей);
  - `logs\svc.log`, `logs\sing-box.log` — UTF-8 без BOM, с автоматической ротацией (например, `lumberjack`, 10 МБ × 5 файлов).

**Учтённые грабли из `bubble.zip`:**
1. **Предпроверка прокси перед сменой** (`15-smena-proksi-odnoy-strokoy.md`): полное SOCKS5-рукопожатие + `CONNECT` до записи конфига и перестройки WFP.
2. **Атомарная синхронизация IP прокси и стены** (`05-stena.md`): адрес прокси не зашит статически — обновление конфига и WFP-фильтра происходит единым шагом.
3. **Защита от подмены DNS провайдером** (`04-dns-podmena.md`): `hijack-dns` + DoH внутри туннеля, блок порта 53 на физических интерфейсах, проверка в `doctor`.
4. **QUIC/UDP не подвешивает приложения** (`03b` №9): явный `reject` для UDP:443 на ветке SOCKS5.
5. **Маршрутизация проверяется по Clash API и логам ядра**, а не по `Get-NetTCPConnection` (`03b` №12).
6. **Обновления MSIX/Electron не ломают правила** (`02b`, `03b` №11): матчинг по `process_name` и `process_path_regex`, а не по жёсткому пути с номером версии.
7. **Никакого PowerShell 5.1, BOM, `HKCU\Run` + `.vbs` и `~/Library/Logs`** (`03b` №3–6, №10, `15`).

---

## 8. План верификации на чистой Windows VM

Релиз и любые правки WFP/маршрутизации **обязательно** проверяются на чистой Windows 11 VM (Hyper-V / VMware / VirtualBox) со снапшотом «до установки»:

1. **Чистая установка** через Inno Setup без установленного Python/Go/.NET.
2. **Проверка маршрута и DNS:** `bubbled-ctl doctor` — выходной IP равен IP купленного SOCKS5; системный DNS совпадает с DoH; `antigravity` идёт в `proxy-relay-out` (по Clash API).
3. **Внешний тест утечек (сниффер `Wireshark`/`tcpdump` на хосте-шлюзе VM):**
   - при нормальной работе с хоста видны пакеты **только** на `<PROXY_IP>:<PROXY_PORT>` (плюс явные `direct`-исключения, если заданы); ни одного пакета UDP:53, IPv6 или прямого трафика Antigravity;
   - при принудительном `taskkill /F /IM sing-box.exe` — 0 утечек; Watchdog завершает Antigravity;
   - при недоступном прокси / неверном пароле — 0 утечек; Gatekeeper блокирует запуск Antigravity;
   - при **перезагрузке VM** — до старта служб и входа в систему 0 пакетов мимо `<PROXY_IP>`.
4. **Проверка отката:** `bubbled-ctl emergency-reset` и штатный Uninstall возвращают обычный доступ с домашним IP, в системе не остаётся Wintun-адаптера и WFP Sublayer; проверка повторяется после перезагрузки.

---

## 9. План реализации по шагам

1. **Каркас репозитория и CI:** инициализация Go-модуля, настройка кросс-сборки Windows (`.exe`) и GitHub Actions (`windows-latest` для Wails v2 и автотестов).
2. **Ядро службы (Этап 1 — MVP):**
   - `internal/secrets` (DPAPI) + `internal/config`;
   - `internal/bridge` (SOCKS5-ретранслятор с ретраями + unit-тесты);
   - `internal/wfp` (Sublayer, `BOOTTIME`/`PERSISTENT` фильтры, транзакции, rollback);
   - `internal/singbox` (генерация конфига, Job Object, Clash API);
   - `internal/watchdog` (SOCKS5+TUN зонд, завершение дерева процессов Antigravity);
   - `internal/ipc` (Named Pipe JSON-RPC) + `cmd/bubbled-svc` + `cmd/bubbled-ctl` (`set-proxy`, `doctor`, `launch-antigravity`, `emergency-reset`).
3. **Desktop UI (`cmd/bubbled-ui` на Wails v2):** системный трей, дашборд состояния, форма смены прокси, редактор `direct`-исключений, вкладка диагностики и логов.
4. **Установщик и приёмка на чистой Windows VM:** Inno Setup + прогон всех тестов утечек из раздела 8.
5. **Этап 2 (PaperVPN / VLESS + Telegram):** `internal/subscription` (парсинг подписок формата `#PaperVPN`), VLESS outbound в `sing-box` (+ опциональный `xray.exe` при `xhttp`), правило Telegram → VLESS, обновление WFP под `<VLESS_IP>`, опция `detour` и переключатель `final`.
