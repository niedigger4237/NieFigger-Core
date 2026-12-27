package route

import (
	"context"
	_ "embed"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/windows"
)

//go:embed nf_dns_policy.ps1
var nfDNSPolicyScript string

// Never search PATH or load user profiles/modules. A blocked provider,
// timeout or malformed response disables cache admission only.
func nfReadWindowsPolicy(index uint32) ([]byte, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	home := filepath.Join(dir, "WindowsPowerShell", "v1.0")
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(home, "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "& {\n"+nfDNSPolicyScript+"\n} -CoreSample -SelectedIndex "+strconv.FormatUint(uint64(index), 10))
	cmd.Dir = dir
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(dir), "WINDIR=" + filepath.Dir(dir), "PSModulePath=" + filepath.Join(home, "Modules"), "PATH=" + dir + ";" + home}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	b, err := cmd.Output()
	if err != nil {
		return nil, tun.ErrNFWindowsDNSUnderlayUnknown
	}
	return b, nil
}
