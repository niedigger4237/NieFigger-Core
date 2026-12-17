package include

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAutoSelectRegistryAndStrictJSON(t *testing.T) {
	ctx := Context(t.Context())
	if _, ok := OutboundRegistry().CreateOptions(C.TypeAutoSelect); !ok {
		t.Fatal("auto_select missing from registry")
	}
	const valid = `{"type":"auto_select","tag":"auto","strategy":"roundRobin","members":[{"tag":"one","outbound":"p1"}]}`
	var config option.Outbound
	if err := json.UnmarshalContext(ctx, []byte(valid), &config); err != nil {
		t.Fatal(err)
	}
	if config.Options.(*option.AutoSelectOutboundOptions).Members[0].Outbound != "p1" {
		t.Fatal("member not decoded")
	}
	data, err := json.MarshalContext(ctx, &config)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.UnmarshalContext(ctx, data, &config); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"type":"auto_select","fallback":"direct"}`,
		`{"type":"auto_select","observer":{"bypass":true}}`,
		`{"type":"auto_select","observer":{"interval":"nonsense"}}`,
		`{"type":"auto_select","members":[{"outbound":"p","server":"example.invalid"}]}`,
		`{"type":"auto_select","least_load":{"bogus":1}}`,
	} {
		var invalid option.Outbound
		if err := json.UnmarshalContext(ctx, []byte(bad), &invalid); err == nil {
			t.Errorf("decoded %s", bad)
		}
	}
}

func testAutoBox(t *testing.T, ctx context.Context, config string) (*box.Box, error) {
	t.Helper()
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
		return nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { instance.Close() })
	return instance, instance.Start()
}

func TestAutoSelectBoxRejectsMissingCycleAndDirect(t *testing.T) {
	for _, extra := range []string{
		"",
		`,{"type":"selector","tag":"exit","outbounds":["auto"]}`,
		`,{"type":"direct","tag":"exit"}`,
		`,{"type":"socks","tag":"exit","server":"127.0.0.1","server_port":8080,"detour":"hidden"},{"type":"direct","tag":"hidden"}`,
		`,{"type":"socks","tag":"exit","server":"127.0.0.1","server_port":8080},{"type":"direct","tag":"exit"}`,
	} {
		config := `{"log":{"disabled":true},"outbounds":[{"type":"auto_select","tag":"auto","strategy":"random","members":[{"tag":"provider","outbound":"exit"}]}` + extra + `]}`
		if _, err := testAutoBox(t, Context(t.Context()), config); err == nil {
			t.Errorf("accepted invalid topology %s", extra)
		}
	}
}

func TestAutoSelectBoxSelector(t *testing.T) {
	const config = `{"log":{"disabled":true},"outbounds":[
	{"type":"selector","tag":"proxy","outbounds":["auto","p"]},
	{"type":"auto_select","tag":"auto","strategy":"roundRobin","members":[{"tag":"provider","outbound":"p"}]},
	{"type":"socks","tag":"p","server":"127.0.0.1","server_port":1080}]}`
	b, err := testAutoBox(t, Context(t.Context()), config)
	if err != nil {
		t.Fatal(err)
	}
	out := b.Outbound().Default().(*group.Selector)
	auto := out.Selected("tcp").(*group.AutoSelect)
	if group.RealTag(out, "tcp") != "auto" || !slices.Equal(auto.All(), []string{"p"}) {
		t.Fatal("wrong selector membership")
	}
	member, err := auto.SelectForConnection(t.Context(), "tcp")
	if err != nil || member.Tag() != "p" {
		t.Fatal("wrong member", err)
	}
	if !out.SelectOutbound("p") || !out.SelectOutbound("auto") {
		t.Fatal("selector switch failed")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = auto.DialContext(t.Context(), "tcp", M.Socksaddr{})
	if !errors.Is(err, group.ErrNoEligibleMember) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("group survived box shutdown: %v", err)
	}
}

func TestAutoSelectLiveDependencyProtection(t *testing.T) {
	const config = `{"log":{"disabled":true},"outbounds":[
	{"type":"auto_select","tag":"auto","strategy":"random","members":[{"tag":"original","outbound":"proxy-hop"}]},
	{"type":"socks","tag":"proxy-hop","server":"127.0.0.1","server_port":1081,"detour":"transport"},
	{"type":"socks","tag":"transport","server":"127.0.0.1","server_port":1082},
	{"type":"direct","tag":"unrelated"}]}`
	ctx := Context(t.Context())
	b, err := testAutoBox(t, ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"transport", "proxy-hop", "unrelated"} {
		err := b.Outbound().Create(ctx, b.Router(), b.LogFactory().Logger(), tag, C.TypeDirect, &option.DirectOutboundOptions{})
		out, ok := b.Outbound().Outbound(tag)
		if tag == "unrelated" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !ok || out.Type() != C.TypeSOCKS || !strings.Contains(err.Error(), "bound to group") {
			t.Fatalf("unsafe replacement of %q: %v", tag, err)
		}
	}
}
