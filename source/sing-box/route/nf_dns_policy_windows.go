package route

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

//go:embed nf_dns_policy.ps1
var nfDNSPolicyScript string

// One reader per observer, exclusively owned by its sampling goroutine.
// Reuse the host, never a policy result. EOF on parent exit ends the loop.
type nfPolicyReader struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func (r *nfPolicyReader) close() {
	if r.cmd == nil {
		return
	}
	r.in.Close()
	_ = r.cmd.Process.Kill()
	_ = r.cmd.Wait()
	*r = nfPolicyReader{}
}

func (r *nfPolicyReader) start() error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	home := filepath.Join(dir, "WindowsPowerShell", "v1.0")
	script := `$ErrorActionPreference = 'Stop'
[Console]::WriteLine('@ready')
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1" -ErrorAction Stop
[Console]::WriteLine('@utility')
Import-Module "$PSHOME\Modules\DnsClient\DnsClient.psd1" -ErrorAction Stop
$probe = {
` + nfDNSPolicyScript + `
}
while ($null -ne ($line = [Console]::ReadLine())) {
    [Console]::WriteLine('@request')
    $response = & $probe -CoreSample -SelectedIndex ([uint32]$line)
    [Console]::WriteLine($response)
}
`
	cmd := exec.Command(filepath.Join(home, "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Dir = dir
	cmd.Env = []string{"SystemRoot=" + filepath.Dir(dir), "WINDIR=" + filepath.Dir(dir), "PSModulePath=" + filepath.Join(home, "Modules"), "PATH=" + dir + ";" + filepath.Join(dir, "Wbem") + ";" + home}
	for _, key := range []string{"TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles", "SystemDrive", "COMPUTERNAME", "USERNAME", "USERDOMAIN", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS", "ProgramW6432", "CommonProgramFiles", "PUBLIC", "ALLUSERSPROFILE", "HOMEDRIVE", "HOMEPATH"} {
		if v, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	// Desktop's signal helper refuses to broadcast Ctrl+C if a third
	// process is attached. Keep the observer on pipes and in the same
	// private job, but never let it inherit the Core console.
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return err
	}
	r.cmd, r.in, r.out = cmd, in, bufio.NewReader(out)
	return nil
}

func (r *nfPolicyReader) read(index uint32) ([]byte, error) {
	budget := 2 * time.Second
	if r.cmd == nil {
		if err := r.start(); err != nil {
			return nil, err
		}
		budget = 6500 * time.Millisecond
	}
	proc := r.cmd.Process
	timer := time.AfterFunc(budget, func() { _ = proc.Kill() })
	_, err := fmt.Fprintln(r.in, index)
	var b []byte
	phase := "start"
	for err == nil {
		b, err = r.out.ReadSlice('\n')
		if err != nil || len(b) == 0 || b[0] != '@' {
			break
		}
		switch strings.TrimSpace(string(b)) {
		case "@ready", "@utility", "@adapters", "@props", "@request", "@module", "@rules", "@global", "@links", "@primary", "@digest":
			phase = strings.TrimSpace(string(b))
		default:
			err = io.ErrUnexpectedEOF
		}
	}
	if !timer.Stop() {
		err = fmt.Errorf("DNS policy %s: %w", phase, os.ErrDeadlineExceeded)
	}
	if err != nil {
		r.close()
		return nil, err
	}
	return b, nil
}
