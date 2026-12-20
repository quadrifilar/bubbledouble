<div align="center">

# BubbleDouble

### Fail-closed сетевая изоляция для Windows: Резидентские SOCKS5 прокси + Xray VPN + WFP Kill-Switch

![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server%202025-0078D6?logo=windows&logoColor=white)
![Go](https://img.shields.io/badge/Go-1.24%2B%20(Zero%20CGO)-00ADD8?logo=go&logoColor=white)
![UI](https://img.shields.io/badge/UI-Wails%20v2%20(WebView2)-DF0000)
![Core](https://img.shields.io/badge/Core-sing--box%20%2B%20Wintun%20%2B%20WFP-2EA043)
![License](https://img.shields.io/badge/License-MIT-blue)

**Универсальный инструмент изоляции трафика Windows без утечек домашнего IP.**  
Защищённые приложения всегда работают строго через **Резидентские SOCKS5 прокси**, выбранные исключения — через **Xray VPN (VLESS)** или **напрямую**, а аппаратный **WFP Kill-Switch** блокирует любые утечки даже при перезагрузке Windows, падении прокси или запуске дочерних процессов.

</div>

---

## Зачем нужен BubbleDouble

Обычные прокси-клиенты и расширенные правила маршрутизации часто пропускают трафик мимо туннеля: через дочерние процессы (`node`, `python`, `language_server`, `git`), через DNS-запросы провайдера (UDP:53), через QUIC (UDP:443), во время перезагрузки ПК или при кратковременном обрыве прокси.

**BubbleDouble** решает эту проблему комплексно на уровне ядра Windows:
- перехватывает **весь** трафик через системный TUN-интерфейс (`sing-box` + `wintun.dll`);
- страхует его жёстким **WFP Kill-Switch (`BOOTTIME` + `PERSISTENT`)** — если туннель или прокси упали, трафик блокируется, а не уходит через домашний IP;
- позволяет гибко разделять трафик между **Резидентскими SOCKS5**, **Xray VPN (VLESS)** и **прямым выходом** без риска случайно «отвязать» защищённые приложения.

---

## Основные возможности

- **🛡️ WFP Kill-Switch (`fwpuclnt.dll`)** — выделенный высокоприоритетный WFP Sublayer с `BOOTTIME`- и `PERSISTENT`-фильтрами. Блокирует обход туннеля, IPv6 и plain DNS (UDP/TCP 53), не ломает стандартный Windows Firewall и чисто откатывается одной командой.
- **🧩 Универсальные «Защищённые приложения»** — готовые пресеты в 1 клик (**Antigravity**, **Claude Desktop / Code**, **ChatGPT / Codex**, **Cursor IDE**) + добавление любых своих `.exe`. Включённые профили привязаны к Резидентским SOCKS5 выше любых исключений.
- **🔀 Гибкая маршрутизация и исключения** — отдельные вкладки **«Исключения через VPN»** (Xray VPN / VLESS: процессы + домены) и **«Исключения напрямую»** (процессы + домены + LAN) с независимыми галочками включения, плюс 3 режима для остального трафика:
  - `all_proxy` — весь остальной трафик через Резидентские SOCKS5 (максимальная изоляция);
  - `direct_default` — остальной трафик напрямую, защищённые приложения строго через SOCKS5;
  - `split_vless` — остальной трафик через Xray VPN (VLESS), защищённые приложения строго через SOCKS5.
- **⚡ Встроенный SOCKS5-релей с ретраями** — работает внутри системной службы `bubbled-svc.exe` без сторонних обёрток (`gost`, Python, `.vbs`/`.bat`), переживает кратковременные сбои прокси, мгновенно отсекает неверные учётные данные и не рвёт длинные SSE-потоки.
- **🛰️ Поддержка Xray VPN (VLESS / Reality)** — импорт подписок (`https://...#Название`) и ссылок `vless://...` (base64, plain, sing-box JSON, Xray JSON). Нативный запуск в `sing-box`, автоматический fallback на `xray.exe` для `xhttp`, предрезолв IPv4 через DoH и опция `detour` (SOCKS5 поверх Xray VPN).
- **🔒 Тройная защита: WFP + Watchdog + Gatekeeper** — контроль на уровне сети, мониторинг живого прокси каждые 2 секунды с настраиваемым завершением процессов и проверка цепочки перед запуском приложения.
- **🖥️ Современный интерфейс (Wails v2 + системный трей)** — живая схема работы системы, диагностика 8 слоёв (`Проверить`), реальная таблица маршрутов через Clash API, просмотр логов и управление автозапуском Windows прямо из UI.

---

## Как распределяется трафик

```text
                    ┌──────────────────────────────────────────┐
                    │            Приложения Windows            │
                    │   (включая дочерние процессы и сервисы)  │
                    └────────────────────┬─────────────────────┘
                                         ▼
           ┌────────────────────────────────────────────────────────────┐
           │    BubbleDouble TUN (sing-box + Wintun + DoH DNS)          │
           │    + WFP Kill-Switch (BOOTTIME / PERSISTENT, блок IPv6/53) │
           └─────┬──────────────────┬──────────────────┬────────────────┘
                 │                  │                  │
                 ▼                  ▼                  ▼
      ┌────────────────────┐ ┌────────────────┐ ┌──────────────────────┐
      │ Защищённые         │ │ Исключения     │ │ Исключения напрямую  │
      │ приложения         │ │ через VPN      │ │ (если включены)      │
      │ (Antigravity,      │ │ (если включены)│ │ + LAN (опционально)  │
      │  Claude, свои exe) │ │                │ │                      │
      └─────────┬──────────┘ └───────┬────────┘ └──────────┬───────────┘
                ▼                    ▼                     ▼
      Резидентские SOCKS5        Xray VPN               Напрямую
       (всегда, приоритет #1)     (VLESS)             (домашний IP)

      * Остальной трафик системы → по выбранному режиму:
        [Резидентские SOCKS5]  |  [Напрямую]  |  [Xray VPN]
```

> **Защита от ошибок настройки:** встроенный динамический валидатор не позволит добавить процессы или домены **активных** «Защищённых приложений» ни в прямые исключения, ни в VPN-исключения.

---

## Тройная защита: WFP, Watchdog и Gatekeeper

| Слой | Когда срабатывает | Что делает |
| :--- | :--- | :--- |
| **WFP Kill-Switch** | Всегда (включая этап загрузки Windows до входа в систему) | Разрешает выход в интернет только через `BubbleDoubleTUN` и шлюзы прокси/VLESS; любой обходной пакет блокируется ядром Windows. |
| **Watchdog** | Каждые 2 секунды в фоне | Проверяет WFP, `sing-box`, Wintun TUN и реальный SOCKS5 `CONNECT`. При отказе (после настраиваемого порога сбоев) может автоматически завершить процессы с флагом **«Завершать при сбое»**. |
| **Gatekeeper** | В момент запуска приложения пользователем | Перед стартом `.exe` выполняет внеочередную проверку всей цепочки (`gatekeeper.check`). Если прокси не отвечает или изоляция выключена — **блокирует запуск** и показывает точную причину, не позволяя приложению стартовать «вхолостую». |

---

## Быстрый старт (Windows 10 / 11 / Server 2025)

### Вариант 1 — Установка одной строчкой в PowerShell (рекомендуется)

Откройте **PowerShell** и выполните команду (при необходимости скрипт сам запросит права Администратора через UAC):

```powershell
irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/install.ps1 | iex
```

> Скрипт **сам скачает и настроит всё необходимое** — ничего искать вручную не нужно:
> - скачает актуальный релиз BubbleDouble (проверив `SHA256SUMS.txt`);
> - автоматически подтянет официальные `sing-box.exe` и `wintun.dll` в `C:\Program Files\BubbleDouble\core\`;
> - установит и запустит системную службу `BubbleDoubleSvc` (при повторном запуске аккуратно обновит бинарники без потери настроек);
> - создаст ярлыки в меню «Пуск», добавит запуск в трей при входе в Windows и откроет интерфейс.

**Полезные флаги установки:**
```powershell
# Дополнительно скачать официальный xray.exe (если ваша подписка VLESS использует xhttp):
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/install.ps1))) -WithXray

# Установить без добавления UI в автозапуск:
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/install.ps1))) -NoAutostart

# Офлайн/локальная установка из уже собранной папки dist\:
.\scripts\install.ps1 -LocalDist .\dist
```

> **Для удалённого VPS / тестовой ВМ по RDP:** добавьте флаг `-TestAllowRDP`, чтобы не потерять RDP-сессию при включении fail-closed WFP. Не используйте этот флаг на обычном ПК.

### Вариант 2 — Готовый архив из GitHub Releases

На странице **Releases** при публикации тега (`v*`) автоматически собирается самодостаточный архив **`BubbleDouble-windows-amd64.zip`**, в котором уже лежат `bubbled-svc.exe`, `bubbled-ctl.exe`, `bubbled-ui.exe`, `core\sing-box.exe` и `core\wintun.dll`. Распакуйте его в `C:\Program Files\BubbleDouble\` и выполните от имени Администратора:

```powershell
cd "C:\Program Files\BubbleDouble"
.\bubbled-svc.exe install
sc.exe start BubbleDoubleSvc
.\bubbled-ui.exe
```

### Первичная настройка в интерфейсе (`bubbled-ui.exe`)

Права администратора для UI **не требуются** — интерфейс общается со службой по защищённому Named Pipe:

1. **Резидентские SOCKS5** — введите строку `логин:пароль@адрес:порт`, нажмите **«Проверить»**, затем **«Применить»** (прокси сохраняется только после успешного handshake и проверки выходного IP).
2. **Защищённые приложения** — отметьте нужные пресеты (Antigravity, Claude, ChatGPT, Cursor) или добавьте свои `.exe`, настройте флаг «Завершать при сбое» и порог Watchdog.
3. **Исключения через VPN** *(опционально)* — вставьте ссылку подписки Xray VPN (`https://...#Название`) или `vless://...`, выберите рабочий узел, укажите процессы/домены и отметьте **«Использовать исключения»**.
4. **Исключения напрямую** *(опционально)* — укажите локальные/российские процессы и домены (например `steam.exe`, `gosuslugi.ru`), отметьте **«Использовать исключения»**.
5. **Статус и запуск** — выберите режим для остального трафика, проверьте живую схему, настройте **Автозапуск Windows** и запускайте защищённые приложения кнопкой **«Запустить (Gatekeeper)»**.
6. **Диагностика** — нажмите **«Проверить»**, чтобы прогнать аудит 8 слоёв (SOCKS5, релей, TUN, WFP, конфликтующие VPN-адаптеры, подмена DNS OS vs DoH, аудит реальных соединений Clash API и доступность Xray VPN).

---

## Автозапуск и системный трей

Управление автозапуском доступно прямо на вкладке **«Статус и запуск» → «Автозапуск Windows»**:

- **Интерфейс в системном трее** — добавляет `"<путь>\bubbled-ui.exe" --minimized` в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. При входе в Windows приложение тихо стартует в трей без всплывающего окна (крестик окна также сворачивает его в трей).
- **Фоновая служба `BubbleDoubleSvc`** — переключает тип запуска службы в Windows SCM (`Automatic` / `Manual`).

---

## Справочник CLI (`bubbled-ctl.exe`)

```powershell
# Статус изоляции и всех слоёв (JSON)
.\bubbled-ctl.exe status

# Проверка и атомарная установка прокси (или через --file <путь>, чтобы скрыть пароль из истории)
.\bubbled-ctl.exe test-proxy "user:pass@ip:port"
.\bubbled-ctl.exe set-proxy --file C:\Temp\proxy.txt

# Управление Xray VPN (VLESS)
.\bubbled-ctl.exe import-vless --file C:\Temp\sub.txt
.\bubbled-ctl.exe vless-status
.\bubbled-ctl.exe select-vless vless-1
.\bubbled-ctl.exe disable-vless

# Переключение маршрута для остального трафика
.\bubbled-ctl.exe set-mode all_proxy       # или direct_default / split_vless

# Универсальный запуск защищённого приложения через Gatekeeper
.\bubbled-ctl.exe launch antigravity
.\bubbled-ctl.exe launch claude
.\bubbled-ctl.exe launch "C:\Program Files\MyApp\app.exe"

# Диагностика, живые соединения и логи
.\bubbled-ctl.exe doctor
.\bubbled-ctl.exe connections
.\bubbled-ctl.exe logs svc                 # или singbox / xray

# Включение и отключение изоляции
.\bubbled-ctl.exe enable
.\bubbled-ctl.exe disable
```

---

## Экстренный откат и удаление

Если служба остановилась или возникла проблема с сетью, **от имени Администратора** выполните:

```powershell
# Снимает все WFP-фильтры (включая BOOTTIME), работает даже если служба мертва
.\bubbled-ctl.exe emergency-reset
```

Полное удаление одной строчкой (PowerShell от имени Администратора — снимает WFP, удаляет службу, автозапуск и файлы):

```powershell
irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/uninstall.ps1 | iex
```

*(Добавьте `-PurgeData`, чтобы удалить также `C:\ProgramData\BubbleDouble` с конфигом и логами.)*

---

## Безопасность и хранение секретов

- Пароли SOCKS5, URL подписок Xray VPN, UUID и секрет Clash API **никогда** не пишутся в `config.json` и логи — они шифруются через **Windows DPAPI** (`CRYPTPROTECT_LOCAL_MACHINE`) в `C:\ProgramData\BubbleDouble\secrets.dpapi`.
- На `secrets.dpapi`, каталог `runtime\` и временные конфиги `runtime\sing-box.json` / `runtime\xray.json` устанавливается защищённый DACL (`SYSTEM` + `Administrators` only, без наследования `BUILTIN\Users`).
- Логгер автоматически редактирует (маскирует) все известные секреты и работает в UTF-8 без BOM с ротацией.
- В UI и CLI отображается только человекочитаемое имя подписки/узла после `#` — UUID и токены не выводятся.

---

## Сборка из исходников (Linux или Windows, Zero CGO)

Требования: **Go 1.24+**, **Node.js 22+**.

```bash
# Запуск всех юнит-тестов
make test

# Автоматическая загрузка официальных core/sing-box.exe и core/wintun.dll в dist/core/
make fetch-core

# Кросс-компиляция службы и CLI под Windows amd64 (dist/bubbled-svc.exe, dist/bubbled-ctl.exe)
make build-windows

# Сборка фронтенда и GUI Wails v2 (dist/bubbled-ui.exe)
make build-ui
```

Для сборки установщика используется [installer/bubbledouble.iss](installer/bubbledouble.iss) (Inno Setup 6).

---

## Структура проекта

```text
bubbledouble/
├── cmd/
│   ├── bubbled-svc/      # Windows-служба (LocalSystem): WFP, релей, sing-box/xray, Watchdog, IPC
│   └── bubbled-ctl/      # CLI и универсальный Gatekeeper
├── internal/
│   ├── bridge/           # Встроенный локальный SOCKS5 + HTTP-релей с ретраями и привязкой к физ. NIC
│   ├── config/           # Атомарное хранение config.json и автомиграция v1 → v2
│   ├── doctor/           # 8-уровневая диагностика (SOCKS5, TUN, WFP, DNS DoH, Clash API, VLESS)
│   ├── ipc/              # Named Pipe JSON-RPC сервер/клиент
│   ├── logging/          # Ротируемый UTF-8 логгер с авторедакцией секретов
│   ├── secrets/          # Шифрование Windows DPAPI + защищённые DACL (файлы и каталоги)
│   ├── service/          # Главный оркестратор службы
│   ├── singbox/          # Генератор конфигов sing-box 1.14+, Job Object runner, Clash API, Xray fallback
│   ├── subscription/     # Парсер подписок Xray VPN / VLESS и санитизация имён
│   ├── watchdog/         # Цикл health-check и завершение дерева процессов на Windows
│   └── wfp/              # Чистые Go-биндинги Win64 WFP без CGO
├── pkg/
│   ├── api/              # Общие типы, пресеты защищённых приложений, динамический валидатор
│   ├── autostart/        # Управление автозапуском Windows (HKCU Run для UI + SCM для службы)
│   └── ipcclient/        # IPC-клиент для UI и внешних утилит
├── ui/                   # Desktop-приложение Wails v2 (WebView2) + нативный Win32 трей
├── scripts/              # PowerShell-скрипты установки и удаления одной строчкой
└── installer/            # Скрипт установщика Inno Setup 6
```

---

## Лицензия

**[MIT](LICENSE)** — внешние бинарники (`sing-box`, `wintun`, `xray`) распространяются под собственными лицензиями.