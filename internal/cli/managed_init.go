package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

// verifyManagedInit prevents an init-token invocation from opening (and
// migrating) the wrong DB. Foreground and non-managed sites retain their
// existing initialization flow.
func verifyManagedInit(ctx context.Context, dataDir string) error {
	const site = "/var/lib/opsx/maintenance/site.json"
	raw, err := os.ReadFile(site)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var identity struct{ Data, CA string }
	if json.Unmarshal(raw, &identity) != nil || identity.Data != filepath.Clean(dataDir) ||
		os.Getenv("OPSX_META_DSN") != "" || os.Getenv("OPSX_MASTER_KEY") != "" {
		return errors.New("请使用本站的实际数据目录，并清除 OPSX_META_DSN 和 OPSX_MASTER_KEY")
	}
	pid, err := exec.CommandContext(ctx, "systemctl", "show", "opsx.service", "--property=MainPID", "--value").Output()
	if err != nil {
		return err
	}
	proc := filepath.Join("/proc", strings.TrimSpace(string(pid)))
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	running, err := os.Stat(filepath.Join(proc, "exe"))
	if err != nil || !os.SameFile(self, running) {
		return errors.New("请在控制面就绪后使用运行中的同一程序")
	}
	cmdline, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	if err != nil {
		return err
	}
	args := strings.Split(strings.TrimSuffix(string(cmdline), "\x00"), "\x00")
	opts := map[string]string{}
	for i := 2; i+1 < len(args); i += 2 {
		opts[args[i]] = args[i+1]
	}
	if opts["--data-dir"] != identity.Data {
		return errors.New("服务数据目录不匹配")
	}
	db, err := store.OpenReadOnly(filepath.Join(dataDir, "opsx.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	pem, err := db.GetSetting(ctx, settingCACertPEM)
	if err != nil {
		return err
	}
	ca, err := pki.ParseCertPEM([]byte(pem))
	if err != nil || pki.Fingerprint(ca) != identity.CA {
		return errors.New("站点 CA 不匹配")
	}
	roots := x509.NewCertPool()
	if external := opts["--tls-cert"]; external != "" {
		cert, err := os.ReadFile(external)
		if err != nil {
			return err
		}
		roots.AppendCertsFromPEM(cert)
	} else {
		roots.AddCert(ca)
	}
	host, port, err := net.SplitHostPort(opts["--listen"])
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	name, _, err := net.SplitHostPort(strings.Split(opts["--advertise"], ",")[0])
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("检查控制面就绪状态: %w", err)
	}
	defer resp.Body.Close()
	var result struct{ Status string }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil || result.Status != "ready" {
		return errors.New("控制面未就绪")
	}
	return nil
}
