package route

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestNFWindowsDNSReaderConsoleIsolation(t *testing.T) {
	var reader nfPolicyReader
	if err := reader.start(); err != nil {
		t.Fatal(err)
	}
	defer reader.close()
	flags := reader.cmd.SysProcAttr.CreationFlags
	if flags&windows.CREATE_NO_WINDOW == 0 || flags&(windows.CREATE_NEW_CONSOLE|windows.DETACHED_PROCESS|windows.CREATE_BREAKAWAY_FROM_JOB) != 0 {
		t.Fatal("DNS policy reader must stay in the job without sharing the Core console")
	}
}
