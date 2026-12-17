package outbound

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/adapter"
)

// RecoveryProgress is a single-generation, single-owner state machine. It
// retains no transport objects. Pass must be serialized by its caller, and
// used only with the same graph while a lifetime lease is held. Do not keep
// a graph across manager mutation or scope shutdown. A future runtime owner
// must validate topology identity before continuing across leases.
type RecoveryProgress struct {
	ctx context.Context
	started map[string]bool
	ready map[string]bool
	observed map[string]bool
	routerDirty bool
	failed error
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
