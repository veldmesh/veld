// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import "encoding/binary"

// Fragment describes one piece of a fragmented IP datagram.
type Fragment struct {
	ID     uint32
	Offset int // byte position of this piece in the fragmented data
	// HeaderEnd is set on the first piece only: the bytes of fragmented data
	// up to the end of the transport header. It is 0 when the piece does not
	// carry that whole header within its IP length.
	HeaderEnd int
}

// ParseFragment reports whether pkt is a piece of a fragmented datagram.
func ParseFragment(pkt []byte) (Fragment, bool) {
	if len(pkt) >= 20 && pkt[0]>>4 == 4 {
		headerLen := int(pkt[0]&0x0F) * 4
		flags := binary.BigEndian.Uint16(pkt[6:8])
		f := Fragment{ID: uint32(binary.BigEndian.Uint16(pkt[4:6])), Offset: int(flags&0x1FFF) * 8}
		if f.Offset == 0 && flags&0x2000 == 0 {
			return Fragment{}, false
		}
		// Bytes past the IP length are discarded by the receiving system.
		end := min(int(binary.BigEndian.Uint16(pkt[2:4])), len(pkt))
		if f.Offset == 0 && headerLen >= 20 && headerLen <= end {
			f.HeaderEnd = transportHeaderLen(Proto(pkt[9]), pkt[headerLen:end])
		}
		return f, true
	}
	if len(pkt) >= 40 && pkt[0]>>4 == 6 {
		return parseIPv6Fragment(pkt)
	}
	return Fragment{}, false
}

func parseIPv6Fragment(pkt []byte) (Fragment, bool) {
	end := min(40+int(binary.BigEndian.Uint16(pkt[4:6])), len(pkt))
	next, offset := pkt[6], 40
	var f Fragment
	start := -1 // where the fragmented data begins, once past the fragment header
	for offset+8 <= end {
		var size int
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			size = 8 + int(pkt[offset+1])*8
		case 51: // authentication header
			size = 8 + int(pkt[offset+1])*4
		case 44:
			value := binary.BigEndian.Uint16(pkt[offset+2 : offset+4])
			f = Fragment{ID: binary.BigEndian.Uint32(pkt[offset+4 : offset+8]), Offset: int(value>>3) * 8}
			if f.Offset == 0 && value&1 == 0 {
				return Fragment{}, false // a whole datagram
			}
			if f.Offset > 0 {
				return f, true
			}
			size, start = 8, offset+8
		default:
			size = 0
		}
		if size == 0 {
			break
		}
		next, offset = pkt[offset], offset+size
	}
	if start < 0 {
		return Fragment{}, false
	}
	if offset <= end {
		if n := transportHeaderLen(Proto(next), pkt[offset:end]); n > 0 {
			f.HeaderEnd = offset - start + n
		}
	}
	return f, true
}

// transportHeaderLen is the length of the transport header at the start of b,
// or 0 when b does not hold all of it.
func transportHeaderLen(proto Proto, b []byte) int {
	n := 0
	switch proto {
	case ProtoTCP:
		if len(b) >= 20 && b[12]>>4 >= 5 {
			n = int(b[12]>>4) * 4
		}
	case ProtoUDP, ProtoICMP, ProtoICMPv6:
		n = 8
	}
	if n > len(b) {
		return 0
	}
	return n
}
