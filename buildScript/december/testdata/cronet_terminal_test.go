//go:build with_naive_outbound && linux && !android && cgo && !with_purego

package naive_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestS19BTerminalProbe(t *testing.T) {
	if dir := os.Getenv("NF_TEST_TERMINAL_GATE"); dir != "" {
		runS19BTerminalChild(t, dir)
		return
	}
	for _, mode := range []string{"delayed", "withheld"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			task := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestS19BTerminalProbe$", "-test.v")
			task.Env = append(os.Environ(), "NF_TEST_TERMINAL_GATE="+dir, "NF_TEST_TERMINAL_MODE="+mode)
			output, err := task.CombinedOutput()
			t.Logf("%s", output)
			if mode == "delayed" {
				if err != nil || !bytes.Contains(output, []byte("released streams=0")) {
					t.Fatalf("delayed callback did not drain: %v", err)
				}
			} else {
				pending := regexp.MustCompile(`(?m)^still blocked streams=1 read=true bytes=[1-9][0-9]*$`)
				if ctx.Err() != context.DeadlineExceeded || !pending.Match(output) {
					t.Fatalf("withheld callback did not remain observable until subprocess deadline: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dir, "released")); !os.IsNotExist(err) {
					t.Fatalf("withheld callback released the stream or could not be inspected: %v", err)
				}
			}
		})
	}
}

func runS19BTerminalChild(t *testing.T, dir string) {
	client := parityClient(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", M.ParseSocksaddr("hold.test:443"))
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{})
	go func() { _, _ = conn.Read(make([]byte, 8192)); close(read) }()
	waitS19BFile(t, filepath.Join(dir, "reading"))
	stopped := make(chan error, 1)
	go func() { stopped <- client.Close() }()
	snapshot := waitS19BFile(t, filepath.Join(dir, "terminal"))
	select {
	case err := <-stopped:
		t.Fatalf("early client shutdown: %v", err)
	case <-read:
		t.Fatal("read returned before terminal callback")
	case <-time.After(200 * time.Millisecond):
	}
	fmt.Printf("still blocked %s\n", snapshot)
	if os.Getenv("NF_TEST_TERMINAL_MODE") == "withheld" {
		// The parent bounds the deliberately stranded process. Observe both
		// waiters until then, so a late completion cannot pass the test.
		select {
		case <-stopped:
			t.Fatal("client shutdown returned without a terminal callback")
		case <-read:
			t.Fatal("read returned without a terminal callback")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client failed to drain after callback")
	}
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("read did not return after the callback")
	}
	fmt.Printf("released %s\n", waitS19BFile(t, filepath.Join(dir, "released")))
}

func waitS19BFile(t *testing.T, path string) string {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for time.Now().Before(end) {
		if b, err := os.ReadFile(path); err == nil {
			return string(b)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("did not see %s", filepath.Base(path))
	return ""
}
