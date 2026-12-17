package device

import "errors"

type nfAWGInitialGenerator func() ([]byte,error)

// SetNieFiggerAWGInitialGenerator installs an optional, concurrency-safe
// generator before IPC starts peers. It owns I1 only, not I2–I5 or junk.
func (device *Device) SetNieFiggerAWGInitialGenerator(generate func() ([]byte,error)) {
	if generate==nil {
		device.nfAWGInitial.Store(nil)
		return
	}
	value:=nfAWGInitialGenerator(generate)
	device.nfAWGInitial.Store(&value)
}

func (device *Device) nfAWGInitialBuffer() ([]byte,error) {
	generate:=device.nfAWGInitial.Load()
	if generate==nil {return nil,nil}
	packet,err:=(*generate)()
	if err!=nil||len(packet)==0||len(packet)>1250 {
		return nil,errors.New("AWG dynamic I1 generation failed")
	}
	// The existing bind owns its framing prefix; never send it as payload.
	buffer:=make([]byte,MessageEncapsulatingTransportSize+len(packet))
	copy(buffer[MessageEncapsulatingTransportSize:],packet)
	return buffer,nil
}
