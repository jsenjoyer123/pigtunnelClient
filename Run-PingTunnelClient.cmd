@echo off
powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%~dp0dist\PingTunnelClient.exe' -Verb RunAs"
