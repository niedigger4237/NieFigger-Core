package adapter

import "context"

// AndroidNetworkRefresh describes an explicit physical-network handover or
// DNS-only refresh from Android's VpnService. It is scoped to one reset.
type AndroidNetworkRefresh struct {
	NetworkID       string
	InterfaceName   string
	PhysicalChanged bool
}

type androidNetworkRefreshKey struct{}

func WithAndroidNetworkRefresh(ctx context.Context, refresh AndroidNetworkRefresh) context.Context {
	return context.WithValue(ctx, androidNetworkRefreshKey{}, refresh)
}

func AndroidNetworkRefreshFromContext(ctx context.Context) (AndroidNetworkRefresh, bool) {
	refresh, ok := ctx.Value(androidNetworkRefreshKey{}).(AndroidNetworkRefresh)
	return refresh, ok
}
