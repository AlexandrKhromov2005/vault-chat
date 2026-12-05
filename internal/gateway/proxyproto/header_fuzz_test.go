package proxyproto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzReadHeader(f *testing.F) {
	v4 := append(append([]byte{}, signature...), cmdProxy, tcpOverV4, 0, 12, 203, 0, 113, 7, 10, 0, 0, 2, 0x30, 0x39, 0x01, 0xBB)
	f.Add(v4)
	f.Add(append(append([]byte{}, signature...), cmdLocal, 0, 0, 0))
	f.Add(append(append([]byte{}, signature...), cmdProxy, tcpOverV6, 0, 36))
	f.Add([]byte("PROXY TCP4 203.0.113.7 10.0.0.2 12345 443\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: gateway\r\n\r\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		source, err := readHeader(r)
		if err != nil {
			return
		}
		consumed := len(data) - r.Len()
		length := int(binary.BigEndian.Uint16(data[14:16]))
		if length > maxLength || consumed != 16+length {
			t.Fatalf("accepted a header of %d bytes declaring %d, consumed %d", len(data), length, consumed)
		}
		if source.IsValid() && source.Addr().Unmap().IsUnspecified() {
			t.Fatalf("accepted unspecified source %s", source)
		}
		if !source.IsValid() && data[12] != cmdLocal {
			t.Fatalf("a PROXY command returned no source")
		}
	})
}
