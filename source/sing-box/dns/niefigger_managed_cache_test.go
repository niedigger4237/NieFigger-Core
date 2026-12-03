package dns

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type nfManagedCacheTransport struct {
	fakeDNSTransport
	generation uint64
	ready bool
	onExchange func()
}

func (t *nfManagedCacheTransport) Type() string { return "nf-android-system" }
func (t *nfManagedCacheTransport) Environment() []string {
	return []string{"managed:" + strconv.FormatUint(t.generation, 10)}
}
func (t *nfManagedCacheTransport) ManagedCacheReady() bool { return t.ready }
func (t *nfManagedCacheTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if !t.ready {
		t.queryCount.Add(1)
		return nil, errors.New("no eligible DNS")
	}
	response, err := t.fakeDNSTransport.Exchange(ctx, message)
	if t.onExchange != nil { t.onExchange() }
	return response, err
}
func (t *nfManagedCacheTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(t.Exchange(ctx, message))
}

func nfManagedCacheFixture() (*Client, *nfManagedCacheTransport, *mDNS.Msg) {
	client := NewClient(ClientOptions{Context: context.Background(), OptimisticTimeout: time.Hour, Logger: log.NewNOPFactory().Logger()})
	transport := &nfManagedCacheTransport{
		fakeDNSTransport: fakeDNSTransport{tag: "dns-local", address: netip.MustParseAddr("192.0.2.1")},
		generation: 1, ready: true,
	}
	message := new(mDNS.Msg).SetQuestion("cache.example.org.", mDNS.TypeA)
	return client, transport, message
}

func TestNFPatch0017ManagedDNSCacheNetworkGeneration(t *testing.T) {
	client, transport, message := nfManagedCacheFixture()
	ctx := context.Background()
	query := func() netip.Addr {
		response, err := client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
		require.NoError(t, err)
		return responseAddress(t, response)
	}
	require.Equal(t, transport.address, query())
	require.Equal(t, transport.address, query())
	require.Equal(t, int32(1), transport.queryCount.Load())
	transport.generation++
	transport.address = netip.MustParseAddr("192.0.2.2")
	require.Equal(t, transport.address, query())
	require.Equal(t, int32(2), transport.queryCount.Load())
	transport.ready = false
	transport.generation++
	_, err := client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
	require.Error(t, err)
	transport.ready = true
	transport.generation++
	transport.address = netip.MustParseAddr("192.0.2.3")
	require.Equal(t, transport.address, query())
	require.Equal(t, int32(4), transport.queryCount.Load())
}

func TestNFPatch0017ManagedDNSCacheRejectsCrossGenerationStore(t *testing.T) {
	client, transport, message := nfManagedCacheFixture()
	ctx := context.Background()
	transport.onExchange = func() { transport.generation++ }
	_, err := client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	transport.onExchange = nil
	transport.address = netip.MustParseAddr("192.0.2.2")
	response, err := client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, transport.address, responseAddress(t, response))
	require.Equal(t, int32(2), transport.queryCount.Load())
}

func TestNFPatch0017ManagedDNSCacheRespectsOptions(t *testing.T) {
	for _, scenario := range []string{"rule disabled", "global disabled", "non-expiring", "response checker"} {
		t.Run(scenario, func(t *testing.T) {
			client, transport, message := nfManagedCacheFixture()
			options := adapter.DNSQueryOptions{}
			var checker func(*mDNS.Msg) bool
			switch scenario {
			case "rule disabled": options.DisableCache = true
			case "global disabled": client.disableCache = true
			case "non-expiring": client.disableExpire = true
			case "response checker": checker = func(*mDNS.Msg) bool { return true }
			}
			for i := 0; i < 2; i++ {
				_, err := client.Exchange(context.Background(), transport, message.Copy(), options, checker)
				require.NoError(t, err)
			}
			require.Equal(t, int32(2), transport.queryCount.Load())
		})
	}
}

func TestNFPatch0017ManagedDNSCacheAsyncAndLookup(t *testing.T) {
	client, transport, message := nfManagedCacheFixture()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		result := make(chan error, 1)
		client.ExchangeAsync(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil, func(response *mDNS.Msg, err error) {
			result <- err
		})
		select {
		case err := <-result: require.NoError(t, err)
		case <-time.After(5*time.Second): t.Fatal("async exchange did not complete")
		}
	}
	require.Equal(t, int32(1), transport.queryCount.Load())
	transport.generation++
	transport.address = netip.MustParseAddr("192.0.2.4")
	for i := 0; i < 2; i++ {
		addresses, err := client.lookupToExchange(ctx, transport, message.Question[0].Name, mDNS.TypeA, adapter.DNSQueryOptions{}, nil)
		require.NoError(t, err)
		require.Equal(t, []netip.Addr{transport.address}, addresses)
	}
	require.Equal(t, int32(2), transport.queryCount.Load())
}

func TestNFPatch0017ManagedDNSCacheNotReadySameGeneration(t *testing.T) {
	client, transport, message := nfManagedCacheFixture()
	ctx := context.Background()
	_, err := client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	transport.ready = false
	_, err = client.Exchange(ctx, transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
	require.Error(t, err)
	require.Equal(t, int32(2), transport.queryCount.Load())
}

func TestNFPatch0017ManagedDNSCachePersistentExcluded(t *testing.T) {
	client, transport, message := nfManagedCacheFixture()
	// A persistent store may not have been initialized yet.
	client.initDNSCacheFunc = func() adapter.DNSCacheStore { return nil }
	for i := 0; i < 2; i++ {
		_, err := client.Exchange(context.Background(), transport, message.Copy(), adapter.DNSQueryOptions{}, nil)
		require.NoError(t, err)
	}
	require.Equal(t, int32(2), transport.queryCount.Load())
}
