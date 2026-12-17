package outbound

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/sagernet/sing-box/adapter"
)

// RecoveryProgress is a single-generation, single-owner state machine. It
// retains a frozen graph for identity comparison only; never invokes its old
// objects after a lease ends. Pass must be serialized by its caller and called
// with a fresh lifetime-protected graph. Discard the progress on shutdown.
type RecoveryProgress struct {
	ctx context.Context
	started map[string]bool
	ready map[string]bool
	observed map[string]bool
	routerDirty bool
	failed error
	identity *RecoveryGraph
}

// RecoveryProgressHooks separate dispatch from local completion. Start may
// return pending after handing work to the existing native owner. Poll must
// be a side-effect-free, generation-specific readiness check (no probe,
// handshake wait, reconnect, or duplicate reset). Observer preparation
// must not start observations; Observe is the late phase.
type RecoveryProgressHooks struct {
	Start func(context.Context, adapter.Outbound) (bool, error)
	Poll func(context.Context, adapter.Outbound) (bool, error)
	IsObserver func(adapter.Outbound) bool
	ResetRouter func(context.Context) error
	Observe func(context.Context, adapter.Outbound) error
}

func NewRecoveryProgress(ctx context.Context) *RecoveryProgress {
	return &RecoveryProgress{
		ctx: ctx,
		started: make(map[string]bool),
		ready: make(map[string]bool),
		observed: make(map[string]bool),
	}
}

// Pass advances a full registered graph. Ready and observed nodes are not
// dispatched twice. Pending nodes are polled only on an explicit later pass;
// no worker/timer is created. Independent ready branches may advance. Any
// callback error permanently fails the generation, rather than replaying
// partially completed effects. The owner must discard it on topology change.
func (p *RecoveryProgress) Pass(g *RecoveryGraph, h RecoveryProgressHooks) (result RecoveryPhaseResult, err error) {
	if p.failed != nil {
		return result, p.failed
	}
	defer func() {
		if err != nil {
			p.failed = err
		}
	}()
	if err = p.ctx.Err(); err != nil {
		return
	}
	if g == nil || h.Start == nil || h.Poll == nil || h.IsObserver == nil || h.ResetRouter == nil || h.Observe == nil {
		return result, errors.New("incomplete recovery progress contract")
	}
	if p.identity == nil {
		for _, node := range g.ordered {
			if !reflect.ValueOf(node.Outbound).Comparable() {
				return result, ErrRecoveryTopologyChanged
			}
		}
		p.identity = g
	} else if !sameRecoveryTopology(p.identity, g) {
		return result, ErrRecoveryTopologyChanged
	}
	var observers []*recoveryGraphNode
	for _, node := range g.ordered {
		if err = p.ctx.Err(); err != nil {
			return
		}
		blocked := false
		for _, dep := range node.deps {
			if !p.ready[dep] {
				blocked = true
				break
			}
		}
		if blocked {
			result.Deferred++
			continue
		}
		if !p.ready[node.tag] {
			var ready bool
			if p.started[node.tag] {
				ready, err = h.Poll(p.ctx, node.Outbound)
			} else {
				p.started[node.tag] = true
				p.routerDirty = true
				ready, err = h.Start(p.ctx, node.Outbound)
			}
			if err != nil {
				return
			}
			if err = p.ctx.Err(); err != nil {
				return
			}
			if !ready {
				result.Deferred++
				continue
			}
			p.ready[node.tag] = true
			p.routerDirty = true
			result.Prepared++
		}
		if h.IsObserver(node.Outbound) && !p.observed[node.tag] {
			observers = append(observers, node)
		}
	}
	if err = p.ctx.Err(); err != nil {
		return
	}
	if p.routerDirty {
		if err = h.ResetRouter(p.ctx); err != nil {
			return
		}
		p.routerDirty = false
		result.RouterReset = true
	}
	for _, node := range observers {
		if err = p.ctx.Err(); err != nil {
			return
		}
		if err = h.Observe(p.ctx, node.Outbound); err != nil {
			return
		}
		p.observed[node.tag] = true
		result.Observed++
	}
	return result, p.ctx.Err()
}

// ErrRecoveryTopologyChanged requires the owner to discard this generation.
// Even a replacement with identical tags and dependencies is a new instance.
var ErrRecoveryTopologyChanged = errors.New("recovery topology changed")

func sameRecoveryTopology(a, b *RecoveryGraph) bool {
	if len(a.ordered) != len(b.ordered) {
		return false
	}
	for _, old := range a.ordered {
		next, ok := b.byTag[old.tag]
		if !ok || !reflect.ValueOf(next.Outbound).Comparable() ||
			old.Outbound != next.Outbound || !slices.Equal(old.deps, next.deps) {
			return false
		}
	}
	return true
}
