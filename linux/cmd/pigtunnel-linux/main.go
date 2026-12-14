package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/engine"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/logging"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/store"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/webui"
)

const appVersion = "1.0.0-linux"

func main() {
	if len(os.Args) < 2 {
		// Launch native GUI if installed, otherwise print usage.
		if guiPath, err := exec.LookPath("pigtunnel-gui"); err == nil && os.Getenv("DISPLAY")+os.Getenv("WAYLAND_DISPLAY") != "" {
			cmd := exec.Command(guiPath)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			_ = cmd.Run()
			return
		}
		printUsage()
		os.Exit(1)
	}

	sub := strings.ToLower(os.Args[1])
	// Allow passing pingtunnel://... directly as first argument
	if strings.HasPrefix(sub, "pingtunnel://") {
		runConnect(os.Args[1:])
		return
	}

	switch sub {
	case "connect", "up", "run":
		runConnect(os.Args[2:])
	case "gui":
		if guiPath, err := exec.LookPath("pigtunnel-gui"); err == nil {
			cmd := exec.Command(guiPath, os.Args[2:]...)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				os.Exit(1)
			}
			return
		}
		runUI(os.Args[2:])
	case "ui", "web":
		runUI(os.Args[2:])
	case "recover", "cleanup":
		runRecover()
	case "version", "-v", "--version":
		fmt.Println("pigtunnel-linux", appVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Неизвестная команда: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`PingTunnel Client for Linux (` + appVersion + `)

Использование:
  pigtunnel-linux ui [--listen 127.0.0.1:19080] [--no-browser] [--core-dir PATH]
      Запускает минимальный веб-интерфейс (вставка ссылки, VPN/Прокси, проверка IP, логи).
      Для режима VPN запускайте через: sudo pigtunnel-linux ui

  pigtunnel-linux connect "pingtunnel://..." [--mode vpn|proxy|system_proxy] [--lport 1080] [--test] [--core-dir PATH]
      Подключается напрямую из терминала (Ctrl+C корректно восстанавливает маршруты и DNS).

  pigtunnel-linux recover
      Откатывает незакрытые маршруты/DNS после аварийного завершения.

  pigtunnel-linux version
      Показывает версию клиента.
`)
}

func runConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	modeOverride := fs.String("mode", "", "переопределить режим: vpn, proxy, system_proxy")
	lportOverride := fs.Int("lport", 0, "переопределить локальный порт прокси")
	coreDir := fs.String("core-dir", "", "папка с бинарниками pingtunnel и tun2socks")
	apiAddr := fs.String("api", "", "локальный HTTP API управления (например 127.0.0.1:19080) для GUI")
	runTest := fs.Bool("test", false, "сразу проверить внешний IP через туннель после подключения")
	_ = fs.Parse(reorderFlagsFirst(args))

	st := store.New("")
	var rawURI string
	if fs.NArg() > 0 {
		rawURI = fs.Arg(0)
	} else if saved, err := st.LoadLastProfile(); err == nil && saved != nil {
		rawURI = uri.ToURI(saved)
	}
	if rawURI == "" {
		fmt.Fprintln(os.Stderr, "Укажите ссылку pingtunnel://... (например: sudo pigtunnel-linux connect \"pingtunnel://host?lport=1080&mode=vpn&key=123456\")")
		os.Exit(1)
	}

	prof, err := uri.Parse(rawURI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка разбора ссылки: %v\n", err)
		os.Exit(1)
	}
	if *modeOverride != "" {
		switch strings.ToLower(*modeOverride) {
		case "vpn":
			prof.Mode = uri.ModeVPN
		case "system_proxy":
			prof.Mode = uri.ModeSystemProxy
		case "proxy":
			prof.Mode = uri.ModeProxy
		default:
			fmt.Fprintf(os.Stderr, "Неизвестный режим: %s\n", *modeOverride)
			os.Exit(1)
		}
	}
	if *lportOverride > 0 {
		prof.LocalPort = *lportOverride
	}

	logger := logging.New("", true)
	defer logger.Close()
	eng := engine.New(st, logger, *coreDir)
	eng.RecoverIfNeeded()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err = eng.Connect(ctx, prof)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Не удалось подключиться: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\nГотово! Лог-файл: %s\nНажмите Ctrl+C для отключения.\n\n", logger.Path())

	doneCh := make(chan struct{})
	var apiSrv *webui.Server
	if *apiAddr != "" {
		apiSrv = webui.NewWithShutdown(eng, *apiAddr, func() {
			select {
			case <-doneCh:
			default:
				close(doneCh)
			}
		})
		go func() {
			_ = apiSrv.ListenAndServe()
		}()
	}

	if *runTest {
		time.Sleep(1800 * time.Millisecond)
		tctx, tcancel := context.WithTimeout(context.Background(), 8*time.Second)
		res := eng.TestTunnel(tctx)
		tcancel()
		fmt.Printf("[IP CHECK] success=%v (%d мс): %s\n", res.Success, res.LatencyMs, res.Message)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-doneCh:
	}

	fmt.Println("\nОтключение и восстановление сети...")
	eng.Disconnect()
	if apiSrv != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = apiSrv.Shutdown(sctx)
		scancel()
	}
}

func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19080", "адрес локального Web UI")
	noBrowser := fs.Bool("no-browser", false, "не открывать браузер автоматически")
	coreDir := fs.String("core-dir", "", "папка с бинарниками pingtunnel и tun2socks")
	_ = fs.Parse(reorderFlagsFirst(args))

	st := store.New("")
	logger := logging.New("", true)
	defer logger.Close()
	eng := engine.New(st, logger, *coreDir)
	eng.RecoverIfNeeded()

	srv := webui.New(eng, *listen)
	url := "http://" + *listen
	fmt.Printf("PingTunnel Linux Web UI: %s\nЛог-файл: %s\nНажмите Ctrl+C для выхода.\n", url, logger.Path())

	if !*noBrowser {
		go openBrowserAsUser(url)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
		fmt.Println("\nОстановка клиента и восстановление сети...")
		eng.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "Ошибка Web UI: %v\n", err)
			eng.Disconnect()
			os.Exit(1)
		}
	}
}

func runRecover() {
	st := store.New("")
	logger := logging.New("", true)
	defer logger.Close()
	eng := engine.New(st, logger, "")
	eng.RecoverIfNeeded()
	fmt.Println("Восстановление завершено.")
}

func openBrowserAsUser(url string) {
	time.Sleep(300 * time.Millisecond)
	targetUser := os.Getenv("SUDO_USER")
	if targetUser == "" && os.Getenv("PKEXEC_UID") != "" {
		if out, err := exec.Command("id", "-nu", os.Getenv("PKEXEC_UID")).Output(); err == nil {
			targetUser = strings.TrimSpace(string(out))
		}
	}
	if targetUser != "" && os.Geteuid() == 0 {
		// Preserve desktop session environment variables when dropping from sudo/pkexec to desktop user.
		cmd := exec.Command("sudo", "-u", targetUser, "env",
			"DISPLAY="+envOr("DISPLAY", ":0"),
			"WAYLAND_DISPLAY="+os.Getenv("WAYLAND_DISPLAY"),
			"XDG_RUNTIME_DIR="+os.Getenv("XDG_RUNTIME_DIR"),
			"DBUS_SESSION_BUS_ADDRESS="+os.Getenv("DBUS_SESSION_BUS_ADDRESS"),
			"xdg-open", url)
		_ = cmd.Start()
		return
	}
	_ = exec.Command("xdg-open", url).Start()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// reorderFlagsFirst moves flags before positional arguments so users can run
// `pigtunnel-linux connect "pingtunnel://..." --mode vpn --test` naturally.
func reorderFlagsFirst(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && a != "--test" && a != "-test" && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}
