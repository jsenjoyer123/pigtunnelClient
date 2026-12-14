# PingTunnel Client (Windows + Linux)

Нативный клиент для **PingTunnel** под **Windows 10/11** (WPF, .NET 10, Wintun VPN + Mixed SOCKS5/HTTP Proxy) и **Linux** (Go, TUN VPN + Mixed SOCKS5/HTTP Proxy + встроенный минимальный Web UI, см. [`linux/README.md`](linux/README.md)).

## Быстрый старт на Linux (Manjaro / Arch / Ubuntu / Fedora)

```bash
git clone https://github.com/jsenjoyer123/pigtunnelClient.git
cd pigtunnelClient/linux
chmod +x scripts/install.sh
./scripts/install.sh

# Web UI (VPN + Прокси):
sudo pigtunnel-linux ui
# Или сразу из терминала с проверкой IP:
sudo pigtunnel-linux connect "pingtunnel://203.0.113.10?lport=1080&mode=vpn&key=123456" --test
```

Подробности для Linux: [`linux/README.md`](linux/README.md).

---

## Windows-клиент: что исправлено по сравнению с другими клиентами

- **Кириллические адаптеры Windows** (например, `Беспроводная сеть`): маршрутизация работает напрямую через Win32 IP Helper API (`iphlpapi.dll` `GetBestRoute2` / `CreateIpForwardEntry2` / `DeleteIpForwardEntry2`) по числовому `InterfaceIndex` — без багов с кодировкой `netsh`.
- **Привязка ICMP-сокета к физическому интерфейсу (`IP_UNICAST_IF` / `-icmp_if`)**: пропатченное ядро `pingtunnel.exe` привязывает raw ICMP-сокет напрямую к физическому Wi-Fi/Ethernet-адаптеру через Win32 `IP_UNICAST_IF`, поэтому пакеты гарантированно обходят сторонние TUN/VPN-адаптеры (например, Karing, WireGuard, Radmin) и не попадают в петлю маршрутизации собственного Wintun VPN.
- **Логирование в файл**: все события движка, маршрутизации, прокси, `pingtunnel` и `tun2socks` пишутся с авто-сбросом в `logs\client.log` (рядом с программой, кнопка **«Файл лога»** в окне).
- **Защита от петли маршрутизации (Routing Loop)**: перед поднятием Wintun всегда добавляется явный bypass-маршрут `<IP_сервера>/32` через исходный физический шлюз, а трафик заворачивается через split-default (`0.0.0.0/1` + `128.0.0.0/1`), не ломая основной маршрут системы.
- **DNS без зависаний и утечек**: на Wintun настраивается MTU `1380` (чтобы ICMP-пакеты не фрагментировались), DNS с `validate=no register=none`, приоритетная метрика `metric=1`, и автоматический сброс кэша `DnsFlushResolverCache`. Ядро `pingtunnel.exe` поддерживает **SOCKS5 UDP ASSOCIATE**, поэтому UDP DNS работает через туннель.
- **Безопасное завершение и авто-восстановление**: дочерние процессы (`pingtunnel.exe`, `tun2socks.exe`) привязаны к Windows **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), а состояние маршрутов и системного прокси сохраняется в `%APPDATA%\PingTunnelClient\recovery.json` для отката даже после аварийного завершения.
- **Устойчивый парсер `pingtunnel://` URI**: корректно разбирает пробелы после `?` (например, `pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456`), параметры `key`, `encrypt`/`encrypt_key`, `password` (v3), `mode`, `lport`, `dns`, `mtu`, `#имя`.
- **Поддержка протоколов v2 и v3**: в комплекте ядра `pingtunnel.exe` (v2 с `-key` и SOCKS5 TCP+UDP) и `pingtunnel-v3.exe` (v3.1 с `-password`).

## Быстрый запуск

Готовая сборка находится в папке `dist\PingTunnelClient.exe` (также можно запускать через ярлык `PingTunnel.lnk` или `Run-PingTunnelClient.cmd` в корне папки).

1. Запустите `PingTunnelClient.exe` (Windows запросит права Администратора — это необходимо для создания Wintun-адаптера, добавления маршрутов и правил Windows Firewall).
2. Вставьте ссылку `pingtunnel://...` в единственное поле (кнопка **«Вставить»**), например `pingtunnel://203.0.113.10?lport=1080&mode=vpn&key=123456`. При желании можно переключить **VPN / Прокси** в шапке окна.
3. Нажмите **«Подключить»** (или `Enter` прямо в поле ссылки). При необходимости раскройте **«Логи ▾»** или нажмите **«Проверить IP»**.

## Сборка из исходников

```powershell
dotnet build PingTunnelClient.sln -c Release
dotnet run --project tests\PingTunnel.Core.Tests\PingTunnel.Core.Tests.csproj -c Release
```

## Ядровые бинарники (`bin/` -> `core/`)

Крупные бинарники не хранятся в Git; перед сборкой поместите их в папку `bin/`:

- `pingtunnel.exe` — PingTunnel v2 клиент из `itismoej/pingtunnel` с нашим патчем [`patches/pingtunnel-windows-ip-unicast-if.patch`](patches/pingtunnel-windows-ip-unicast-if.patch) (`-icmp_if` / Win32 `IP_UNICAST_IF`, SOCKS5 TCP + UDP ASSOCIATE, `-key`, `-encrypt`, `-encrypt-key`)
- `pingtunnel-v3.exe` — PingTunnel v3.1 официальный клиент (`-password`, `-encrypt`, `-socks5`)
- `tun2socks.exe` — `xjasonlyu/tun2socks` v2.6.0
- `wintun.dll` — официальный подписанный драйвер WireGuard LLC Wintun 0.14.1 (amd64)
