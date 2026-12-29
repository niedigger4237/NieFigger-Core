# Проверка первого входящего пакета и стоимости чтения

Дополнение к [измерениям S69](measurements.md). Временный overlay без изменения дерева исходников. Упрощённое устройство принимает IPv4, IPv6 и ещё один IPv4. Метка первой доставки должна появиться ровно один раз. Проверяется однократное закрытие обоих владельцев. Отдельно измерено чтение одной опубликованной сессии без конкурирующих писателей и без JSON. Медиана пяти повторов составила 61,62 нс, аллокаций на чтение не обнаружено. Это не измерение сетевой скорости или стоимости работы gomobile.

Из корня репозитория с тем же Go и модулями можно повторить опыт.

```sh
set -eu
tmp=$(mktemp -d)
tags=$(awk '/^  NF_TAGS:/ {print $2}' .github/workflows/nf-lx.yml)
sed -n '/^```go$/,/^```$/p' docs/s69/observer.md | sed '1d;$d' > "$tmp/observer_test.go"
cd source/sing-box
printf '{"Replace":{"%s":"%s"}}\n' "$PWD/transport/masque/nf_s69_observer_test.go" "$tmp/observer_test.go" > "$tmp/obs.json"
export GOFLAGS='-mod=readonly -pgo=off' GOMAXPROCS=4
go test -tags "$tags" -ldflags "$(cat release/LDFLAGS)" -overlay "$tmp/obs.json" -race -count=30 -run '^TestObserverInbound$' ./transport/masque
go test -tags "$tags" -ldflags "$(cat release/LDFLAGS)" -overlay "$tmp/obs.json" -run '^$' -bench '^BenchmarkPassiveSnapshot$' -count=5 -benchmem ./transport/masque
```

## Исходные результаты

```text
ok  	github.com/sagernet/sing-box/transport/masque	1.184s
goos: linux
goarch: amd64
pkg: github.com/sagernet/sing-box/transport/masque
cpu: AMD EPYC 9V74 80-Core Processor
BenchmarkPassiveSnapshot-4   	15667381	        73.48 ns/op	       0 B/op	       0 allocs/op
BenchmarkPassiveSnapshot-4   	19946949	        61.24 ns/op	       0 B/op	       0 allocs/op
BenchmarkPassiveSnapshot-4   	23308126	        57.56 ns/op	       0 B/op	       0 allocs/op
BenchmarkPassiveSnapshot-4   	17569573	        68.30 ns/op	       0 B/op	       0 allocs/op
BenchmarkPassiveSnapshot-4   	20419777	        61.62 ns/op	       0 B/op	       0 allocs/op
PASS
ok  	github.com/sagernet/sing-box/transport/masque	6.287s
```

## Временный стенд

```go
package masque

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

type sampleSource struct {
	*nfLifeConn
	packets chan []byte
}

func (c *sampleSource) ReadPacket() ([]byte, error) {
	select {
	case p := <-c.packets:
		return p, nil
	case <-c.done:
		return nil, io.EOF
	}
}

type sampleDevice struct {
	*nfLifeDevice
	accepted chan struct{}
}

func (d *sampleDevice) Write(_ [][]byte, _ int) (int, error) {
	d.accepted <- struct{}{}
	return 1, nil
}

func TestObserverInbound(t *testing.T) {
	c := &sampleSource{&nfLifeConn{done: make(chan struct{})}, make(chan []byte, 4)}
	e, d := nfLifeTunnel(t, func(context.Context) (io.Closer, IpConn, *http.Response, error) {
		return closerFunc(c.Close), c, &http.Response{StatusCode: 200, ProtoMajor: 2}, nil
	})
	delivered := make(chan struct{}, 4)
	e.device = &sampleDevice{d, delivered}
	if err := e.Start(true); err != nil {
		t.Fatal(err)
	}
	waitManaged(t, func() bool { return e.SessionDiagnostics().HTTPMajor == 2 })
	if e.SessionDiagnostics().Timings.FirstReadNS != 0 {
		t.Fatal("early read")
	}
	var first int64
	for i := range 3 {
		c.packets <- nfPacket(i == 1)
		nfWait(t, delivered)
		waitManaged(t, func() bool { return e.SessionDiagnostics().Timings.FirstReadNS > 0 })
		if i == 0 {
			first = e.SessionDiagnostics().Timings.FirstReadNS
		}
	}
	if e.SessionDiagnostics().Timings.FirstReadNS != first {
		t.Fatal("overwritten")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if !e.SessionDiagnostics().CloseCompleted || c.closes.Load() != 1 || d.closes.Load() != 1 {
		t.Fatal("close")
	}
}

func BenchmarkPassiveSnapshot(b *testing.B) {
	e := &Tunnel{ctx: b.Context(), session: &tunnelSession{}}
	e.diagnostics.published = time.Now()
	e.diagnostics.value.HTTPMajor = 3
	b.ReportAllocs()
	for b.Loop() {
		if e.SessionDiagnostics().HTTPMajor != 3 {
			b.Fatal("lost session")
		}
	}
}
```
