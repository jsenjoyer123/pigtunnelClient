# PingTunnel Client for Linux

Нативный однофайловый клиент для **PingTunnel** под Linux (Manjaro / Arch, Ubuntu / Debian, Fedora) с минимальным веб-интерфейсом (`ui`) и CLI-режимом (`connect`).

## Возможности
- **Режим VPN (TUN + `tun2socks`)**: поднимает `pigtun0` (`198.18.0.2/24`, MTU `1380`), добавляет `/32` bypass-маршрут к серверу через физический интерфейс (автоматически обходит сторонние TUN/VPN/Docker адаптеры), заворачивает трафик через split-default (`0.0.0.0/1` + `128.0.0.0/1`), настраивает DNS через `resolvectl` (`systemd-resolved`) или с резервной копией `/etc/resolv.conf`.
- **Режим Прокси (без `root`)**: единый порт `127.0.0.1:<lport>` принимает одновременно **SOCKS5** и **HTTP/HTTPS `CONNECT`**. Установщик выдаёт `cap_net_raw+ep` ядру `pingtunnel`, поэтому режим Прокси работает без `sudo`.
- **Минимальный Web UI (`pigtunnel-linux ui`)**: тёмный интерфейс на `http://127.0.0.1:19080` — вставить ссылку `pingtunnel://...`, переключить **VPN / Прокси**, нажать **Подключить**, проверить IP и посмотреть живые логи. Без зависимостей от GTK/Qt/WebKit.
- **Авто-восстановление и чистый выход**: дочерние процессы запускаются с `Pdeathsig=SIGTERM`, а маршруты/DNS сохраняются в `~/.config/pigtunnel/recovery.json` и откатываются при `Ctrl+C` или при следующем запуске (`pigtunnel-linux recover`).
- **Лог-файл + ICMP-диагностика**: подробные логи пишутся в `~/.local/state/pigtunnel/client.log`; при `0 pong` автоматически выполняется проверка `ping -I <phys_dev>` к серверу и `1.1.1.1`.

## Быстрая установка (Manjaro / Arch / Ubuntu / Fedora)

```bash
# Зависимости на Manjaro / Arch:
sudo pacman -S --needed go git curl unzip iproute2

# Установка клиента и ядер (pingtunnel + tun2socks):
git clone https://github.com/jsenjoyer123/pigtunnelClient.git
cd pigtunnelClient/linux
chmod +x scripts/install.sh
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
# Минимальный UI в браузере (VPN + Прокси):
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
