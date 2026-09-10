package network

import (
	"context"
	"github.com/google/gopacket"
	"time"
)

// CaptureOptions defines the configuration for a network capture session.
type CaptureOptions struct {
	Interface   string
	Promiscuous bool
	SnapshotLen int32
	Timeout     time.Duration
	BPFFilter   string
}

// PacketCapturer provides an OS-agnostic interface for capturing traffic.
type PacketCapturer interface {
	Start(ctx context.Context) (<-chan gopacket.Packet, error)
	Stop() error
	Stats() (CaptureStats, error)
}

// CaptureStats holds metrics about the capture session.
type CaptureStats struct {
	PacketsReceived int
	PacketsDropped  int
}
