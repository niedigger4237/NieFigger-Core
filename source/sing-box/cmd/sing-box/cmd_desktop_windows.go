package main

import (
	"fmt"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/spf13/cobra"
)

func init() {
	for _, name := range []string{"desktop-cache-count", "desktop-cache-clear"} {
		mainCommand.AddCommand(&cobra.Command{Use: name, Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error {
			count, err := cachefile.DesktopCache(name == "desktop-cache-clear")
			if err != nil {
				return fmt.Errorf("private DNS cache unavailable")
			}
			fmt.Println(count)
			return nil
		}})
	}
}
