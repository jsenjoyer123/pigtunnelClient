# PingTunnel Client for Linux

Нативный однофайловый клиент для **PingTunnel** под Linux (Manjaro / Arch, Ubuntu / Debian, Fedora) с минимальным веб-интерфейсом (`ui`) и CLI-режимом (`connect`).

## Возможности
- **Нативный Desktop GUI (`pigtunnel-gui`)**: минимальное тёмное GTK3-окно (вставить ссылку `pingtunnel://...`, переключить **VPN / Прокси**, нажать **Подключить**, **Проверить IP**, **Логи ▾**, **Файл лога**). Само окно работает от обычного пользователя (Wayland + X11 + буфер обмена), а права запрашиваются через `pkexec` только при включении VPN-режима.
- **Режим VPN (TUN + `tun2socks`)**: поднимает `pigtun0` (`198.18.0.1/15`, MTU `1380`), отключает строгий `rp_filter` на `all`/физическом/TUN-интерфейсах (важно для Manjaro/Arch), добавляет `/32` bypass-маршрут к серверу через физический интерфейс, заворачивает трафик через split-default (`0.0.0.0/1` + `128.0.0.0/1`), настраивает TCP DNS (`options use-vc` в `/etc/resolv.conf` или DoT через `resolvectl`) — чтобы DNS не падал на UDP 53.
- **Режим Прокси (без `root`)**: единый порт `127.0.0.1:<lport>` принимает одновременно **SOCKS5** и **HTTP/HTTPS `CONNECT`**. Установщик выдаёт `cap_net_raw+ep` ядру `pingtunnel`, поэтому режим Прокси работает без `sudo`.
- **Запасной Web UI (`pigtunnel-linux ui`)**: тёмный веб-интерфейс на `http://127.0.0.1:19080` для систем без GTK3 или удалённых серверов.
- **Авто-восстановление и чистый выход**: дочерние процессы запускаются с `Pdeathsig=SIGTERM`, а маршруты/DNS сохраняются в `~/.config/pigtunnel/recovery.json` и откатываются при `Ctrl+C` или при следующем запуске (`pigtunnel-linux recover`).
- **Лог-файл + ICMP-диагностика**: подробные логи пишутся в `~/.local/state/pigtunnel/client.log`; при `0 pong` автоматически выполняется проверка `ping -I <phys_dev>` к серверу и `1.1.1.1`.

## Быстрая установка (Manjaro / Arch / Ubuntu / Fedora)

```bash
# Зависимости на Manjaro / Arch:
sudo pacman -S --needed go git curl unzip iproute2 python-gobject gtk3

# Установка клиента, GUI и ядер (pingtunnel + tun2socks):
git clone https://github.com/jsenjoyer123/pigtunnelClient.git
cd pigtunnelClient/linux
./scripts/install.sh
```

Либо собрать нативный пакет Manjaro / Arch через `PKGBUILD`:

```bash
cd pigtunnelClient/linux/packaging/arch
makepkg -si
```

> Для установки без `sudo` (в `~/.local/bin` и `~/.local/share/pigtunnel/core`): `./scripts/install.sh --user`.

## Запуск

```bash
# Нативное окно GUI (или «PingTunnel Client» в меню приложений Manjaro):
pigtunnel-gui

# Запасной Web UI в браузере (VPN + Прокси):
sudo pigtunnel-linux ui

# Минимальный UI без sudo (только Прокси):
pigtunnel-linux ui

# Быстрый запуск из терминала с автопроверкой IP:
sudo pigtunnel-linux connect "pingtunnel://203.0.113.10?lport=1080&mode=vpn&key=123456" --test

# Только прокси из терминала (без sudo):
pigtunnel-linux connect "pingtunnel://203.0.113.10?lport=1080&mode=proxy&key=123456" --test

# Аварийный откат маршрутов/DNS (если процесс убили SIGKILL):
sudo pigtunnel-linux recover
```

## Тесты и кросс-сборка

```bash
cd linux
go test -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o pigtunnel-linux ./cmd/pigtunnel-linux
```
