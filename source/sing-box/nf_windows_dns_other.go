//go:build !windows

package box

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/option"
)

func nfConfigureWindowsDNS(ctx context.Context, _ option.Options) (context.Context, error) {
	return ctx, fmt.Errorf("nf_windows_persistent_dns is Windows-only")
}
