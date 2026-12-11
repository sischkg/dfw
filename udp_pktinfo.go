package dfw

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// udpSocket wraps a UDP connection and, where the platform supports it, reads
// the datagram's destination address and arrival interface (IP_PKTINFO /
// IPV6_RECVPKTINFO). That lets the server report the true LocalAddr for a
// wildcard listener and send the reply from the same address and interface,
// which matters on multi-homed or wildcard-bound hosts.
type udpSocket struct {
	conn *net.UDPConn
	port uint16
	v4   *ipv4.PacketConn // non-nil when IPv4 pktinfo is enabled
	v6   *ipv6.PacketConn // non-nil when IPv6 pktinfo is enabled
}

// newUDPSocket wraps conn and enables destination/interface control messages
// for its address family. If the platform does not support them the socket
// still works; it just falls back to the bound address for LocalAddr.
func newUDPSocket(conn *net.UDPConn, isV4 bool) *udpSocket {
	u := &udpSocket{conn: conn}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		u.port = uint16(la.Port)
	}
	if isV4 {
		p := ipv4.NewPacketConn(conn)
		if err := p.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err == nil {
			u.v4 = p
		}
	} else {
		p := ipv6.NewPacketConn(conn)
		if err := p.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err == nil {
			u.v6 = p
		}
	}
	return u
}

// readFrom reads one datagram. remote is the sender; dst is the datagram's
// destination address (zero when unavailable) and ifIndex the arrival
// interface, both for forming the reply's source.
func (u *udpSocket) readFrom(buf []byte) (n int, remote netip.AddrPort, dst netip.Addr, ifIndex int, err error) {
	switch {
	case u.v4 != nil:
		var cm *ipv4.ControlMessage
		var src net.Addr
		n, cm, src, err = u.v4.ReadFrom(buf)
		if err != nil {
			return
		}
		remote = toAddrPort(src)
		if cm != nil {
			dst, _ = netip.AddrFromSlice(cm.Dst)
			ifIndex = cm.IfIndex
		}
		return
	case u.v6 != nil:
		var cm *ipv6.ControlMessage
		var src net.Addr
		n, cm, src, err = u.v6.ReadFrom(buf)
		if err != nil {
			return
		}
		remote = toAddrPort(src)
		if cm != nil {
			dst, _ = netip.AddrFromSlice(cm.Dst)
			ifIndex = cm.IfIndex
		}
		return
	default:
		n, remote, err = u.conn.ReadFromUDPAddrPort(buf)
		return
	}
}

// writeTo sends b to remote. When src is valid the datagram is sent from that
// source address and interface, matching the address the query arrived on.
func (u *udpSocket) writeTo(b []byte, src netip.Addr, ifIndex int, remote netip.AddrPort) error {
	dstAddr := net.UDPAddrFromAddrPort(remote)
	switch {
	case u.v4 != nil:
		var cm *ipv4.ControlMessage
		if src.IsValid() {
			cm = &ipv4.ControlMessage{Src: src.Unmap().AsSlice(), IfIndex: ifIndex}
		}
		_, err := u.v4.WriteTo(b, cm, dstAddr)
		return err
	case u.v6 != nil:
		var cm *ipv6.ControlMessage
		if src.IsValid() {
			cm = &ipv6.ControlMessage{Src: src.AsSlice(), IfIndex: ifIndex}
		}
		_, err := u.v6.WriteTo(b, cm, dstAddr)
		return err
	default:
		_, err := u.conn.WriteToUDPAddrPort(b, remote)
		return err
	}
}
