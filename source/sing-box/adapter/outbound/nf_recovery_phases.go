package outbound

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/adapter"
)

// RecoveryPhaseHooks are synchronous, caller-owned operations. Prepare must
// report local readiness for this generation, not remote server availability.
// A false result means deferred; it must not start a second native recovery.
// For observer nodes Prepare checks local readiness only, without refreshing
// observations. Observe is the separate late refresh phase.
type RecoveryPhaseHooks struct {
	Prepare func(context.Context, adapter.Outbound) (bool, error)
	ResetRouter func(context.Context) error
	IsObserver func(adapter.Outbound) bool
	Observe func(context.Context, adapter.Outbound) error
}

// RecoveryPhaseResult contains counts only, not transport configuration or
// retained instances. Deferred nodes include transitive blocked consumers.
// It is not a proof of publication safety or remote connectivity.
type RecoveryPhaseResult struct {
	Prepared int
	Deferred int
	Observed int
	RouterReset bool
}

// RunPhases executes one synchronous pass on a lifetime-protected graph.
// full selects every registered node; otherwise changed selects those nodes
// and their consumers. Unselected prerequisites are assumed locally healthy
// by the caller. Empty partial selection does no work. The caller owns Busy
// handling, generation lifetime, and native asynchronous completion; this
// method never waits, retries, dials, or falls back to a different route.
// A failed callback aborts the pass; already executed effects are not rolled
// back. Do not automatically replay a partially executed plan.
func (g *RecoveryGraph) RunPhases(ctx context.Context, full bool, changed []string, hooks RecoveryPhaseHooks) (RecoveryPhaseResult, error) {
	var result RecoveryPhaseResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	selected := make(map[string]bool, len(g.ordered))
	for _, tag := range changed {
		if _, ok := g.byTag[tag]; !ok {
			return result, errors.New("unknown recovery graph change")
		}
		selected[tag] = true
	}
	for _, node := range g.ordered {
		if full {
			selected[node.tag] = true
			continue
		}
		for _, dep := range node.deps {
			if selected[dep] {
				selected[node.tag] = true
				break
			}
		}
	}
	if len(selected) == 0 {
		return result, nil
	}
	if hooks.Prepare == nil || hooks.ResetRouter == nil || hooks.IsObserver == nil || hooks.Observe == nil {
		return result, errors.New("incomplete recovery phase hooks")
	}

	ready := make(map[string]bool, len(selected))
	observers := make([]*recoveryGraphNode, 0)
	for _, node := range g.ordered {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if !selected[node.tag] {
			continue
		}
		blocked := false
		for _, dep := range node.deps {
			if selected[dep] && !ready[dep] {
				blocked = true
				break
			}
		}
		if blocked {
			result.Deferred++
			continue
		}
		localReady, err := hooks.Prepare(ctx, node.Outbound)
		if err != nil {
			return result, err
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if !localReady {
			result.Deferred++
			continue
		}
		ready[node.tag] = true
		result.Prepared++
		if hooks.IsObserver(node.Outbound) {
			observers = append(observers, node)
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := hooks.ResetRouter(ctx); err != nil {
		return result, err
	}
	result.RouterReset = true
	for _, node := range observers {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := hooks.Observe(ctx, node.Outbound); err != nil {
			return result, err
		}
		result.Observed++
	}
	return result, ctx.Err()
}
