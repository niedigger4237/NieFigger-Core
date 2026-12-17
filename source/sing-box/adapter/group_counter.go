package adapter

// PerConnectionCounterTag selects exactly one configured outbound counter from
// the route captured for this connection. Never ask a live selector again.
// A true second result means the chain is dynamic, even if no tag is tracked.
func PerConnectionCounterTag[T any](chain []Outbound, configured map[string]T) (string, bool) {
	if len(chain) < 2 {
		return "", false
	}
	if _, ok := chain[len(chain)-2].(PerConnectionGroup); !ok {
		return "", false
	}
	for i := len(chain) - 1; i >= 0; i-- {
		tag := chain[i].Tag()
		if _, ok := configured[tag]; ok {
			return tag, true
		}
	}
	return "", true
}
