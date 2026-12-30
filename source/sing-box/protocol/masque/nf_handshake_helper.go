package masque

// NFHandshakeHelper permits only an already enrolled, independently
// authenticated CONNECT-IP client. The caller owns just its packet socket.
func (w *Outbound) NFHandshakeHelper() bool {
	return w.static != nil && w.options.NFHandshakeCompatible()
}
