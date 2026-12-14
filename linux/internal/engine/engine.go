package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/logging"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/netlinux"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/probe"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/proxy"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/store"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

type Status string

const (
	StatusDisconnected  Status = "disconnected"
	StatusConnecting    Status = "connecting"
	StatusConnected     Status = "connected"
	StatusDisconnecting Status = "disconnecting"
	StatusError         Status = "error"
)

type Snapshot struct {
	Status       Status       `json:"status"`
	Message      string       `json:"message"`
	IsRoot       bool         `json:"is_root"`
	Profile      *uri.Profile `json:"profile,omitempty"`
	ProfileURI   string       `json:"profile_uri,omitempty"`
	LogFilePath  string       `json:"log_file_path"`
	UptimeSec    int64        `json:"uptime_sec"`
	RxBytes      int64        `json:"rx_bytes"`
	TxBytes      int64        `json:"tx_bytes"`
	RxBytesPerS  float64      `json:"rx_bps"`
	TxBytesPerS  float64      `json:"tx_bps"`
	PongRttMs    *float64     `json:"pong_rtt_ms,omitempty"`
	Connections  int          `json:"connections"`
}

var (
	pongRe    = regexp.MustCompile(`(?i)pong from [^\s]+ ([0-9.]+(?:ms|µs|us|s))`)
	showNetRe = regexp.MustCompile(`(?i)(\d+)/\d+Connections`)
)

type Engine struct {
	store   *store.Store
	logger  *logging.Logger
	routing *netlinux.Manager
	coreDir string

	mu            sync.Mutex
	status        Status
	statusMsg     string
	activeProfile *uri.Profile
	physRoute     *netlinux.PhysicalRouteInfo
	recovery      *store.RecoveryState
	ptCmd         *exec.Cmd
	t2sCmd        *exec.Cmd
	mixed         *proxy.MixedServer
	sessionCancel context.CancelFunc
	connectedAt   time.Time
	lastPongMs    *float64
	ptConns       int
	showNetCount  atomic.Int64
	rxBytes       int64
	txBytes       int64
	rxBps         float64
	txBps         float64
}

func New(st *store.Store, logger *logging.Logger, coreDir string) *Engine {
	e := &Engine{
		store:     st,
		logger:    logger,
		coreDir:   coreDir,
		status:    StatusDisconnected,
		statusMsg: "Вставьте ссылку pingtunnel:// и нажмите «Подключить»",
	}
	e.routing = netlinux.NewManager(func(msg string) {
		e.logger.Write("vpn", "INFO", msg)
	})
	return e
}

func (e *Engine) Logger() *logging.Logger { return e.logger }
func (e *Engine) Store() *store.Store     { return e.store }

func (e *Engine) RecoverIfNeeded() {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.store.LoadRecovery()
	if err != nil || rec == nil {
		return
	}
	e.logger.Write("recovery", "WARN", "Обнаружены незакрытые сетевые настройки от прошлого запуска — выполняется откат...")
	e.routing.TearDown(rec)
	_ = e.store.ClearRecovery()
}

func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	var uptime int64
	if e.status == StatusConnected && !e.connectedAt.IsZero() {
		uptime = int64(time.Since(e.connectedAt).Seconds())
	}
	var prof *uri.Profile
	var profURI string
	if e.activeProfile != nil {
		prof = e.activeProfile.Clone()
		profURI = uri.ToURI(prof)
	}
	var pongCopy *float64
	if e.lastPongMs != nil {
		v := *e.lastPongMs
		pongCopy = &v
	}
	return Snapshot{
		Status:      e.status,
		Message:     e.statusMsg,
		IsRoot:      netlinux.IsRoot(),
		Profile:     prof,
		ProfileURI:  profURI,
		LogFilePath: e.logger.Path(),
		UptimeSec:   uptime,
		RxBytes:     e.rxBytes,
		TxBytes:     e.txBytes,
		RxBytesPerS: e.rxBps,
		TxBytesPerS: e.txBps,
		PongRttMs:   pongCopy,
		Connections: e.ptConns,
	}
}

func (e *Engine) Connect(ctx context.Context, profile *uri.Profile) error {
	e.mu.Lock()
	if e.status == StatusConnected || e.status == StatusConnecting {
		e.disconnectLocked(false)
	}

	if err := profile.Validate(); err != nil {
		e.mu.Unlock()
		return err
	}
	clone := profile.Clone()

	e.logger.Write("engine", "INFO", fmt.Sprintf("=== НАЧАЛО ПОДКЛЮЧЕНИЯ: %s | mode=%s | lport=%d | proto=%s | root=%v ===",
		clone.ServerAddress(), clone.Mode, clone.LocalPort, clone.ProtocolVersion, netlinux.IsRoot()))

	ptBin, err := e.resolveBinary(clone.ProtocolVersion)
	if err != nil {
		e.mu.Unlock()
		return err
	}

	var t2sBin string
	if clone.Mode == uri.ModeVPN {
		if !netlinux.IsRoot() {
			e.mu.Unlock()
			return errors.New("для режима VPN (TUN) требуются права root (запустите через sudo или pkexec, либо переключитесь в режим Прокси)")
		}
		t2sBin, err = e.findCoreFile("tun2socks")
		if err != nil {
			e.mu.Unlock()
			return fmt.Errorf("не найден бинарник tun2socks: %w (запустите linux/scripts/install.sh)", err)
		}
	}

	e.status = StatusConnecting
	e.statusMsg = "Подключение к " + clone.ServerAddress() + "..."
	e.lastPongMs = nil
	e.ptConns = 0
	e.showNetCount.Store(0)
	e.recovery = &store.RecoveryState{}

	sessCtx, cancel := context.WithCancel(context.Background())
	e.sessionCancel = cancel
	e.mu.Unlock()

	fail := func(err error) error {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.logger.Write("engine", "ERROR", "Ошибка подключения: "+err.Error())
		e.disconnectLocked(false)
		e.status = StatusError
		e.statusMsg = err.Error()
		return err
	}

	// Resolve server IP and real physical NIC
	var phys *netlinux.PhysicalRouteInfo
	serverIP, err := e.routing.ResolveServerIPv4(ctx, clone.ServerHost)
	if err != nil {
		if clone.Mode == uri.ModeVPN {
			return fail(err)
		}
		e.logger.Write("vpn", "WARN", "Не удалось разрешить IPv4 сервера: "+err.Error())
	} else {
		p, rerr := e.routing.FindPhysicalRoute(serverIP, clone.TunDevice)
		if rerr != nil {
			if clone.Mode == uri.ModeVPN {
				return fail(rerr)
			}
			e.logger.Write("vpn", "WARN", "Не удалось определить физический маршрут: "+rerr.Error())
		} else {
			phys = p
		}
	}

	// Note: On Linux, /32 bypass route + rp_filter=0 already pins server ICMP to phys.Device cleanly
	// without forcing -icmp_l (which can break if IP changes). Only bind -icmp_l when explicitly specified
	// in the URI OR when non-root Proxy mode needs to bypass a third-party virtual TUN adapter.
	if phys != nil && clone.IcmpListenAddress == "" && phys.LocalIP != "" && !netlinux.IsRoot() && phys.BypassedVirtual {
		ip := net.ParseIP(phys.ServerIP)
		if ip == nil || !ip.IsLoopback() {
			clone.IcmpListenAddress = phys.LocalIP
			e.logger.Write("engine", "INFO", fmt.Sprintf("Авто-привязка ICMP к физическому адаптеру %s (IP=%s)", phys.Device, phys.LocalIP))
		}
	}

	// Add /32 server bypass route whenever root and (VPN mode or third-party TUN detected)
	if phys != nil && netlinux.IsRoot() && (clone.Mode == uri.ModeVPN || phys.BypassedVirtual) {
		e.mu.Lock()
		e.recovery.VPNRoutesApplied = true
		e.recovery.ServerIP = phys.ServerIP
		e.recovery.PhysicalDevice = phys.Device
		e.recovery.PhysicalGateway = phys.Gateway
		if clone.Mode == uri.ModeVPN {
			e.recovery.TunDevice = clone.TunDevice
		}
		_ = e.store.SaveRecovery(e.recovery)
		e.mu.Unlock()

		if err := e.routing.AddServerBypassRoute(phys); err != nil {
			return fail(err)
		}
	}

	backendPort := pickAvailablePort(clone.InternalBackendSocksPort(), clone.LocalPort)
	ptArgs, err := BuildPingtunnelArgs(clone, backendPort)
	if err != nil {
		return fail(err)
	}

	e.logger.Write("engine", "INFO", fmt.Sprintf("Запуск ядра (%s): %s %s", clone.ProtocolVersion, filepath.Base(ptBin), formatArgsSafe(ptArgs)))
	ptCmd, err := e.startChild("pingtunnel", ptBin, ptArgs)
	if err != nil {
		return fail(fmt.Errorf("не удалось запустить pingtunnel: %w", err))
	}
	e.mu.Lock()
	e.ptCmd = ptCmd
	e.physRoute = phys
	e.mu.Unlock()

	if err := waitForTCPPort(ctx, backendPort, 10*time.Second); err != nil {
		return fail(fmt.Errorf("pingtunnel не открыл SOCKS5 порт 127.0.0.1:%d: %w", backendPort, err))
	}
	e.logger.Write("engine", "INFO", fmt.Sprintf("Локальный SOCKS5 бэкенд готов на 127.0.0.1:%d", backendPort))

	mixed := proxy.NewMixedServer(clone.LocalPort, backendPort, func(msg string) {
		e.logger.Write("proxy", "INFO", msg)
	})
	if err := mixed.Start(); err != nil {
		return fail(fmt.Errorf("не удалось запустить смешанный прокси на 127.0.0.1:%d: %w", clone.LocalPort, err))
	}
	e.mu.Lock()
	e.mixed = mixed
	e.mu.Unlock()

	if clone.Mode == uri.ModeSystemProxy {
		e.mu.Lock()
		e.routing.EnableSystemProxy(clone.LocalPort, e.recovery)
		_ = e.store.SaveRecovery(e.recovery)
		e.mu.Unlock()
	} else if clone.Mode == uri.ModeVPN {
		t2sArgs := BuildTun2SocksArgs(clone.TunDevice, backendPort, clone.MTU)
		e.logger.Write("engine", "INFO", "Запуск tun2socks: "+strings.Join(t2sArgs, " "))
		t2sCmd, err := e.startChild("tun2socks", t2sBin, t2sArgs)
		if err != nil {
			return fail(fmt.Errorf("не удалось запустить tun2socks: %w", err))
		}
		e.mu.Lock()
		e.t2sCmd = t2sCmd
		e.mu.Unlock()

		if err := e.routing.WaitForTunDevice(ctx, clone.TunDevice, 12*time.Second); err != nil {
			return fail(err)
		}
		e.mu.Lock()
		err = e.routing.ConfigureTunAndRoutes(clone.TunDevice, clone.MTU, clone.DNSServers, phys, e.recovery)
		_ = e.store.SaveRecovery(e.recovery)
		e.mu.Unlock()
		if err != nil {
			return fail(err)
		}
	}

	_ = e.store.SaveLastProfile(clone)

	var modeDesc string
	switch clone.Mode {
	case uri.ModeVPN:
		modeDesc = fmt.Sprintf("VPN (%s) + Прокси 127.0.0.1:%d", clone.TunDevice, clone.LocalPort)
	case uri.ModeSystemProxy:
		modeDesc = fmt.Sprintf("Системный прокси 127.0.0.1:%d", clone.LocalPort)
	default:
		modeDesc = fmt.Sprintf("SOCKS5 + HTTP прокси 127.0.0.1:%d", clone.LocalPort)
	}

	e.mu.Lock()
	e.activeProfile = clone
	e.connectedAt = time.Now()
	e.status = StatusConnected
	e.statusMsg = "Подключено • " + modeDesc
	e.mu.Unlock()

	e.logger.Write("status", "INFO", "Connected: "+modeDesc)
	go e.statsLoop(sessCtx)
	go e.startupPongCheck(sessCtx)
	return nil
}

func (e *Engine) startupPongCheck(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3500 * time.Millisecond):
	}
	e.mu.Lock()
	if e.status != StatusConnected {
		e.mu.Unlock()
		return
	}
	pong := e.lastPongMs
	phys := e.physRoute
	e.mu.Unlock()

	if pong != nil {
		e.logger.Write("engine", "INFO", fmt.Sprintf("Связь с PingTunnel сервером подтверждена (pong %.1f мс).", *pong))
		return
	}
	e.logger.Write("engine", "WARN", "За 3.5 сек не получено ни одного pong от сервера (0 pong). Запускаю ICMP-диагностику...")
	if phys != nil && phys.ServerIP != "" {
		srvOK, srvDetail := netlinux.DirectICMPPing(ctx, phys.Device, phys.ServerIP)
		ctrlOK, ctrlDetail := netlinux.DirectICMPPing(ctx, phys.Device, "1.1.1.1")
		e.logger.Write("engine", "WARN", fmt.Sprintf("ICMP-диагностика (%s): сервер %s -> %v (%s); 1.1.1.1 -> %v (%s)",
			phys.Device, phys.ServerIP, srvOK, srvDetail, ctrlOK, ctrlDetail))
	}
}

func (e *Engine) Disconnect() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disconnectLocked(true)
}

func (e *Engine) disconnectLocked(emitLog bool) {
	if e.sessionCancel != nil {
		e.sessionCancel()
		e.sessionCancel = nil
	}
	if e.recovery != nil {
		e.routing.TearDown(e.recovery)
		e.recovery = nil
	}
	if e.t2sCmd != nil {
		stopChildProc(e.t2sCmd)
		e.t2sCmd = nil
	}
	if e.mixed != nil {
		_ = e.mixed.Close()
		e.mixed = nil
	}
	if e.ptCmd != nil {
		stopChildProc(e.ptCmd)
		e.ptCmd = nil
	}
	_ = e.store.ClearRecovery()

	e.activeProfile = nil
	e.physRoute = nil
	e.connectedAt = time.Time{}
	e.lastPongMs = nil
	e.ptConns = 0
	e.rxBytes, e.txBytes, e.rxBps, e.txBps = 0, 0, 0, 0

	if emitLog {
		e.status = StatusDisconnected
		e.statusMsg = "Отключено"
		e.logger.Write("engine", "INFO", "=== ОТКЛЮЧЕНО ===")
	}
}

func (e *Engine) TestTunnel(ctx context.Context) probe.Result {
	e.mu.Lock()
	st := e.status
	prof := e.activeProfile
	hasPong := e.lastPongMs != nil
	phys := e.physRoute
	e.mu.Unlock()

	if st != StatusConnected || prof == nil {
		return probe.Result{Success: false, Message: "Сначала подключите туннель, затем нажмите «Проверить IP»."}
	}

	e.logger.Write("probe", "INFO", fmt.Sprintf("Проверка туннеля через 127.0.0.1:%d (таймаут 5 сек, hasPong=%v)...", prof.LocalPort, hasPong))
	res := probe.ProbeViaSocks5(ctx, prof.LocalPort, hasPong, prof.ServerHost, 5*time.Second)

	if !res.Success && !hasPong && phys != nil && phys.ServerIP != "" {
		srvOK, srvDetail := netlinux.DirectICMPPing(ctx, phys.Device, phys.ServerIP)
		ctrlOK, ctrlDetail := netlinux.DirectICMPPing(ctx, phys.Device, "1.1.1.1")
		e.logger.Write("probe", "INFO", fmt.Sprintf("ICMP-диагностика (%s): сервер %s -> %v (%s); 1.1.1.1 -> %v (%s)",
			phys.Device, phys.ServerIP, srvOK, srvDetail, ctrlOK, ctrlDetail))
		switch {
		case ctrlOK && !srvOK:
			res.Message = fmt.Sprintf("Физический канал (%s) работает (1.1.1.1: %s), но %s не отвечает даже на обычный ICMP. Проверьте доступность сервера с текущей сети.", phys.Device, ctrlDetail, phys.ServerIP)
		case ctrlOK && srvOK:
			res.Message = fmt.Sprintf("Сервер %s пингуется (%s), но pingtunnel получил 0 pong. Проверьте key/шифрование или запущен ли pingtunnel -type server.", phys.ServerIP, srvDetail)
		case !ctrlOK && !srvOK:
			res.Message = fmt.Sprintf("ICMP не проходит на адаптере %s (1.1.1.1: %s). Проверьте файрвол/провайдера.", phys.Device, ctrlDetail)
		}
	}

	lvl := "WARN"
	if res.Success {
		lvl = "INFO"
	}
	e.logger.Write("probe", lvl, res.Message)
	return res
}

func (e *Engine) statsLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var prevRx, prevTx int64
	prevTime := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			dt := now.Sub(prevTime).Seconds()
			if dt < 0.2 {
				dt = 0.2
			}
			e.mu.Lock()
			if e.status != StatusConnected || e.activeProfile == nil {
				e.mu.Unlock()
				return
			}
			var rx, tx int64
			var active int64
			if e.mixed != nil {
				rx, tx, active = e.mixed.Stats()
			}
			if e.activeProfile.Mode == uri.ModeVPN {
				if tunRx, tunTx, ok := netlinux.ReadInterfaceBytes(e.activeProfile.TunDevice); ok {
					if tunRx > rx {
						rx = tunRx
					}
					if tunTx > tx {
						tx = tunTx
					}
				}
			}
			rxBps := float64(rx-prevRx) / dt
			txBps := float64(tx-prevTx) / dt
			if rxBps < 0 {
				rxBps = 0
			}
			if txBps < 0 {
				txBps = 0
			}
			prevRx, prevTx, prevTime = rx, tx, now
			e.rxBytes, e.txBytes, e.rxBps, e.txBps = rx, tx, rxBps, txBps
			if int(active) > e.ptConns {
				e.ptConns = int(active)
			}
			e.mu.Unlock()
		}
	}
}

func (e *Engine) startChild(source, binPath string, args []string) (*exec.Cmd, error) {
	cmd := exec.Command(binPath, args...)
	configureChildProc(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	go e.pipeOutput(source, stdout)
	go e.pipeOutput(source, stderr)
	go func() {
		err := cmd.Wait()
		e.handleChildExit(source, cmd, err)
	}()
	return cmd, nil
}

func (e *Engine) pipeOutput(source string, r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if source == "pingtunnel" {
			if m := pongRe.FindStringSubmatch(line); len(m) == 2 {
				if ms, ok := parseGoDurationMs(m[1]); ok {
					e.mu.Lock()
					e.lastPongMs = &ms
					e.mu.Unlock()
				}
				e.logger.Write("pingtunnel", "INFO", line)
				continue
			}
			if m := showNetRe.FindStringSubmatch(line); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil {
					e.mu.Lock()
					e.ptConns = n
					e.mu.Unlock()
				}
				if e.showNetCount.Add(1)%5 == 1 {
					e.logger.Write("pingtunnel", "INFO", line)
				}
				continue
			}
			if strings.Contains(line, "[Client).ping]") && !strings.Contains(line, "ERROR") {
				if e.showNetCount.Load() <= 3 {
					e.logger.Write("pingtunnel", "DEBUG", line)
				}
				continue
			}
		}

		lvl := "INFO"
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "ERROR") || strings.Contains(upper, "FATAL") {
			lvl = "ERROR"
		} else if strings.Contains(upper, "WARN") {
			lvl = "WARN"
		}
		e.logger.Write(source, lvl, line)
	}
}

func (e *Engine) handleChildExit(source string, cmd *exec.Cmd, waitErr error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.status == StatusDisconnected || e.status == StatusDisconnecting {
		return
	}
	if cmd != e.ptCmd && cmd != e.t2sCmd {
		return
	}
	e.logger.Write("engine", "ERROR", fmt.Sprintf("Процесс %s неожиданно завершился (%v). Откат сетевых настроек...", source, waitErr))
	e.disconnectLocked(false)
	e.status = StatusError
	e.statusMsg = fmt.Sprintf("Процесс %s остановился (%v). См. лог.", source, waitErr)
}

func (e *Engine) resolveBinary(ver uri.ProtocolVersion) (string, error) {
	name := "pingtunnel"
	if ver == uri.ProtoV3 {
		name = "pingtunnel-v3"
	}
	p, err := e.findCoreFile(name)
	if err != nil {
		return "", fmt.Errorf("не найден бинарник %s: %w (запустите linux/scripts/install.sh)", name, err)
	}
	return p, nil
}

func (e *Engine) findCoreFile(name string) (string, error) {
	var dirs []string
	if e.coreDir != "" {
		dirs = append(dirs, e.coreDir)
	}
	if envDir := os.Getenv("PIGTUNNEL_CORE_DIR"); envDir != "" {
		dirs = append(dirs, envDir)
	}
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		dirs = append(dirs, filepath.Join(base, "core"), base)
	}
	if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && os.Geteuid() == 0 {
		dirs = append(dirs, filepath.Join("/home", sudoUser, ".local", "share", "pigtunnel", "core"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".local", "share", "pigtunnel", "core"))
	}
	dirs = append(dirs, "/usr/local/lib/pigtunnel/core", "/usr/lib/pigtunnel/core")

	for _, d := range dirs {
		cand := filepath.Join(d, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", os.ErrNotExist
}

func pickAvailablePort(preferred, avoid int) int {
	for offset := 0; offset < 50; offset++ {
		cand := preferred + offset
		if cand > 65535 {
			cand = 20000 + offset
		}
		if cand == avoid {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cand))
		if err == nil {
			_ = ln.Close()
			return cand
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return preferred
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func waitForTCPPort(ctx context.Context, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 250*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(120 * time.Millisecond)
	}
	return errors.New("таймаут ожидания TCP-порта")
}

func parseGoDurationMs(raw string) (float64, bool) {
	d, err := time.ParseDuration(strings.ReplaceAll(strings.TrimSpace(raw), "µ", "u"))
	if err != nil {
		return 0, false
	}
	return float64(d.Microseconds()) / 1000.0, true
}
