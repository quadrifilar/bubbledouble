# Чек-лист приёмки BubbleDouble на чистой Windows 11 VM

> Правило из опыта `bubble.zip`: ни один билд, работающий с системным файрволом/WFP и TUN, нельзя запускать на основной машине без предварительного прогона на чистой Windows VM со снапшотом.

## Подготовка VM

1. Развернуть чистую **Windows 11 x64 VM** (Hyper-V / VMware / VirtualBox) с сетевым адаптером в режиме NAT/Host-Bridged, чтобы на **хосте** можно было запустить `Wireshark` или `tcpdump` на виртуальном интерфейсе VM.
2. Положить рядом с `dist\`:
   - `dist\bubbled-svc.exe`
   - `dist\bubbled-ctl.exe`
   - `dist\bubbled-ui.exe`
   - `dist\core\sing-box.exe` (официальный релиз `sing-box` 1.11+/1.12+ для `windows-amd64`)
   - `dist\core\wintun.dll` (официальный `wintun` `amd64`)
3. Сделать снапшот **`clean-windows-before-install`**.

## Шаг 1. Установка и первичная настройка

1. От имени администратора установить службу:
   - Для **локальной VM** (есть консоль):
     ```powershell
     .\bubbled-svc.exe install
     sc.exe start BubbleDoubleSvc
     ```
   - Для **удалённого VPS (Windows Server 2025 по RDP)** — обязательно с тестовым флагом сохранения RDP:
     ```powershell
     .\bubbled-svc.exe install --test-allow-rdp --test-allow-rdp-cidr <ВАШ_IP>/32
     sc.exe start BubbleDoubleSvc
     ```
     *(Флаг `--test-allow-rdp` сам подхватывает IP активных RDP-сессий на порту 3389, а `--test-allow-rdp-cidr` жёстко фиксирует ваш IP, чтобы вы могли переподключаться по RDP и после перезагрузки VPS. Для продакшн-машины этот флаг не использовать.)*
2. Убедиться, что служба запущена (`sc.exe query BubbleDoubleSvc`), а в `C:\ProgramData\BubbleDouble\logs\svc.log` нет ошибок.
3. Задать прокси одной строкой (выполняется предпроверка до применения):
   ```powershell
   .\bubbled-ctl.exe set-proxy "user:pass@<PROXY_IP>:<PROXY_PORT>"
   ```
   Ожидание: `[OK] Proxy verified & applied atomically: exit IP = <PROXY_IP>`.

## Шаг 2. Проверка слоёв (`doctor`)

```powershell
.\bubbled-ctl.exe doctor
```
Ожидание — `Overall: PASS`:
- `SOCKS5 Proxy`: `PASS`, выходной IP = IP прокси;
- `Local SOCKS5 Relay`: `PASS`;
- `sing-box & Wintun TUN`: `PASS`, указан ненулевой LUID;
- `WFP Kill-Switch`: `PASS`, Sublayer активен;
- `DNS Integrity (OS vs DoH)`: `PASS`;
- `Clash API Routing Audit`: `PASS`, 0 утечек `direct` для Antigravity.

## Шаг 3. Внешний тест утечек (Wireshark / tcpdump на хосте VM!)

Запустить захват на хосте с фильтром:
```text
not host <PROXY_IP> and not arp and not net 192.168.0.0/16 and not net 10.0.0.0/8
```

Проверить 4 сценария:
1. **Штатная работа:** открыть браузер, запустить `curl.exe https://api.ipify.org`, запустить Antigravity через `.\bubbled-ctl.exe launch-antigravity`.
   - Ожидание: на хосте **0 пакетов** мимо `<PROXY_IP>:<PROXY_PORT>` (нет UDP:53, нет IPv6).
2. **Падение `sing-box.exe`:** выполнить `taskkill /F /IM sing-box.exe`.
   - Ожидание: 0 утечек на хосте; в течение 2–4 с Watchdog завершает Antigravity (`svc.log` фиксирует kill).
3. **Недоступный прокси / неверный пароль:** временно заблокировать `<PROXY_IP>` на хосте или указать битый прокси.
   - Ожидание: `bubbled-ctl.exe set-proxy` с неверным паролем отклоняет смену, не ломая текущую; при падении текущего прокси Watchdog убивает Antigravity, а `launch-antigravity` блокирует повторный запуск.
4. **Перезагрузка VM:** перезагрузить Windows и смотреть Wireshark на хосте **до входа в систему**.
   - Ожидание: `BOOTTIME`-фильтры WFP не пропускают ни одного пакета мимо `<PROXY_IP>` до старта `BubbleDoubleSvc`.

## Шаг 4. Проверка аварийного отката

```powershell
.\bubbled-ctl.exe emergency-reset
.\bubbled-svc.exe uninstall
```
Перезагрузить VM и проверить:
- `curl.exe https://api.ipify.org` возвращает домашний IP;
- в `Get-NetAdapter` нет `BubbleDoubleTUN`;
- штатный Брандмауэр Windows не повреждён.
