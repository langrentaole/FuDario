package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fudario/internal/mirror"
)

func main() {
	port, err := resolvePort(os.Getenv("PORT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	projectDir, err := resolveProjectDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "FuDario 启动失败。", err.Error())
		os.Exit(1)
	}

	dataDir := strings.TrimSpace(os.Getenv("FUDARIO_DATA_DIR"))
	if dataDir == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			fmt.Fprintln(os.Stderr, "FuDario 启动失败。", homeErr.Error())
			os.Exit(1)
		}
		dataDir = filepath.Join(home, "Library", "Application Support", "FuDario")
	}

	srv, err := mirror.NewServer(mirror.Config{
		Port:      port,
		PublicDir: filepath.Join(projectDir, "public"),
		DataDir:   dataDir,
		ProxyURL:  os.Getenv("CLAUDE_PROXY_URL"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "FuDario 启动失败。", err.Error())
		os.Exit(1)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	localURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		if isAddrInUse(err) {
			if checkRunningFuDario(localURL) {
				fmt.Println("FuDario 已在运行，直接打开 " + localURL)
				os.Exit(0)
			}
			otherPort := 4174
			if port == 4174 {
				otherPort = 4175
			}
			fmt.Fprintf(os.Stderr, "端口 %d 已被占用。可换用其他端口，例如 PORT=%d npm run start\n", port, otherPort)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "FuDario 启动失败。", err.Error())
		os.Exit(1)
	}

	httpServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	fmt.Println("FuDario 已启动，打开 " + localURL)
	fmt.Println("按 Ctrl+C 停止。")

	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "FuDario 运行异常。", err.Error())
		os.Exit(1)
	}
}

func resolvePort(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 4173, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 1 || parsed > 65535 {
		return 0, errors.New("PORT must be an integer between 1 and 65535.")
	}
	return parsed, nil
}

func resolveProjectDir() (string, error) {
	if explicit := strings.TrimSpace(os.Getenv("FUDARIO_PROJECT_DIR")); explicit != "" {
		return explicit, nil
	}
	if cwd, err := os.Getwd(); err == nil {
		if info, statErr := os.Stat(filepath.Join(cwd, "public", "index.html")); statErr == nil && !info.IsDir() {
			return cwd, nil
		}
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	candidate := filepath.Clean(filepath.Join(filepath.Dir(exePath), ".."))
	if info, statErr := os.Stat(filepath.Join(candidate, "public", "index.html")); statErr == nil && !info.IsDir() {
		return candidate, nil
	}
	return "", errors.New("未找到 public/index.html")
}

func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

func checkRunningFuDario(localURL string) bool {
	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodHead, localURL+"/", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK && resp.Header.Get("X-FuDario") == "1"
}
