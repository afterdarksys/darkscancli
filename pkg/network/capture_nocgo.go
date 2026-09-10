//go:build !cgo

package network

import (
	"context"
	"fmt"
	"github.com/google/gopacket"
)

type PCAPCapturer struct{}

func NewPCAPCapturer(CaptureOptions) (*PCAPCapturer, error) {
	return nil, fmt.Errorf("packet capture requires a CGO build with libpcap")
}
func (*PCAPCapturer) Start(context.Context) (<-chan gopacket.Packet, error) {
	return nil, fmt.Errorf("packet capture unavailable without CGO")
}
func (*PCAPCapturer) Stop() error { return nil }
func (*PCAPCapturer) Stats() (CaptureStats, error) {
	return CaptureStats{}, fmt.Errorf("packet capture unavailable without CGO")
}
