// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import (
	"encoding/binary"
	"testing"
)

// ipv6Frag builds an IPv6 fragment, with optional extension headers after the
// fragment header (they are part of the fragmented data).
func ipv6Frag(offset int, more bool, next byte, data []byte) []byte {
	p := make([]byte, 48+len(data))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(8+len(data)))
	p[6] = 44
	p[40] = next
	v := uint16(offset/8) << 3
	if more {
		v |= 1
	}
	binary.BigEndian.PutUint16(p[42:44], v)
	binary.BigEndian.PutUint32(p[44:48], 0x01020304)
	copy(p[48:], data)
	return p
}

func TestParseFragment(t *testing.T) {
	udp := make([]byte, 16)
	tcp := make([]byte, 32)
	tcp[12] = 0x80                                              // 32-byte header
	destOpts := append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, udp...) // options, then UDP
	cases := []struct {
		name string
		pkt  []byte
		want Fragment
		ok   bool
	}{
		{"ipv6 first, udp", ipv6Frag(0, true, 17, udp), Fragment{ID: 0x01020304, HeaderEnd: 8}, true},
		{"ipv6 first, tcp options", ipv6Frag(0, true, 6, tcp), Fragment{ID: 0x01020304, HeaderEnd: 32}, true},
		{"ipv6 first, cut tcp header", ipv6Frag(0, true, 6, tcp[:24]), Fragment{ID: 0x01020304}, true},
		{"ipv6 first, header after options", ipv6Frag(0, true, 60, destOpts), Fragment{ID: 0x01020304, HeaderEnd: 16}, true},
		{"ipv6 later", ipv6Frag(1400, false, 17, udp), Fragment{ID: 0x01020304, Offset: 1400}, true},
		{"ipv6 whole datagram", ipv6Frag(0, false, 17, udp), Fragment{}, false},
		{"ipv4 unfragmented", []byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}, Fragment{}, false},
		{"too short", []byte{0x45}, Fragment{}, false},
	}
	for _, c := range cases {
		got, ok := ParseFragment(c.pkt)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func FuzzParseFragment(f *testing.F) {
	f.Add(ipv6Frag(0, true, 60, make([]byte, 24)))
	f.Add([]byte{0x4f, 0, 0, 20, 0, 1, 0x20, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		got, _ := ParseFragment(pkt)
		if got.HeaderEnd < 0 || got.HeaderEnd > len(pkt) {
			t.Errorf("HeaderEnd %d outside a %d-byte packet", got.HeaderEnd, len(pkt))
		}
	})
}
