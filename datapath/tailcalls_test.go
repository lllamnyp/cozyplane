/*
Copyright 2026 The Cozyplane Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package datapath

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// These tests need root and skip without it (see newHairpinBed).

// pinDir makes a directory for pins that goes with the test.
func pinDir(t *testing.T) string {
	t.Helper()
	if err := EnsureBPFFS(); err != nil {
		t.Skipf("bpffs: %v", err)
	}
	dir, err := os.MkdirTemp(filepath.Dir(PinRoot), "cozyplane-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// echo is a client's connection to an echo server.
type echo int

func (b *hairpinBed) echoServer(ns netns.NsHandle, ip string) {
	b.t.Helper()
	b.in(ns, func() {
		l, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", ip, hairpinPort))
		b.must("listen", err)
		b.t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
			}
		}()
	})
}

func (b *hairpinBed) connect(ns netns.NsHandle, to string) (echo, error) {
	b.t.Helper()
	fd := -1
	var err error
	b.in(ns, func() {
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); err != nil {
			return
		}
		tv := unix.Timeval{Sec: 2}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		sa := &unix.SockaddrInet4{Port: hairpinPort}
		copy(sa.Addr[:], net.ParseIP(to).To4())
		// A signal does not stop a connect, and asking again tells how it went.
		for err = unix.EINTR; errors.Is(err, unix.EINTR) || errors.Is(err, unix.EALREADY); {
			err = unix.Connect(fd, sa)
		}
		if errors.Is(err, unix.EISCONN) {
			err = nil
		}
	})
	b.t.Cleanup(func() { _ = unix.Close(fd) })
	return echo(fd), err
}

func (e echo) roundTrip() error {
	if _, err := unix.Write(int(e), []byte("x")); err != nil {
		return err
	}
	var err error
	for err = unix.EINTR; errors.Is(err, unix.EINTR); {
		_, err = unix.Read(int(e), make([]byte, 1))
	}
	return err
}

func TestTailCallsOutliveTheAgent(t *testing.T) {
	const floatingIP = "198.51.100.10"
	b := newHairpinBed(t)
	b.must("set tail calls", b.mgr.objs.setTailCalls(pinDir(t)))
	plain := b.pod("10.244.0.9", 0, 0)
	vpc := b.pod("10.10.0.5", hairpinNet, 1)
	b.must("routes", b.mgr.SyncRoutes([]Route{{Table: 1, CIDR: "0.0.0.0/0", Kind: RouteInternet}}))
	b.must("floating IP", b.mgr.SetFloating(floatingIP, vpc.ip, hairpinNet))

	// A server outside the node, which finds the floating IP at the uplink.
	up, err := netlink.LinkByIndex(b.uplink)
	b.must("uplink", err)
	b.in(b.wire, func() {
		out, err := netlink.LinkByName("up0p")
		b.must("wire", err)
		addr, _ := netlink.ParseAddr(hairpinRouter + "/24")
		b.must("server address", netlink.AddrAdd(out, addr))
		b.must("floating IP neighbour", netlink.NeighSet(&netlink.Neigh{
			LinkIndex: out.Attrs().Index, Family: netlink.FAMILY_V4, State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(floatingIP), HardwareAddr: up.Attrs().HardwareAddr,
		}))
	})
	b.echoServer(b.wire, hairpinRouter)

	pods := map[string]hairpinPod{"default-network pod": plain, "pod with a floating IP": vpc}
	open := map[string]echo{}
	for name, p := range pods {
		c, err := b.connect(p.ns, hairpinRouter)
		if err == nil {
			err = c.roundTrip()
		}
		if err != nil {
			t.Fatalf("%s, with the agent: %v", name, err)
		}
		open[name] = c
	}

	// The agent exits: its descriptors close, the attached programs stay.
	b.must("close", b.mgr.objs.Close())
	for name, p := range pods {
		if err := open[name].roundTrip(); err != nil {
			t.Errorf("%s: open connection: %v", name, err)
		}
		c, err := b.connect(p.ns, hairpinRouter)
		if err == nil {
			err = c.roundTrip()
		}
		if err != nil {
			t.Errorf("%s: new connection: %v", name, err)
		}
	}
}

func TestPruneTailCalls(t *testing.T) {
	b := newHairpinBed(t)
	dir := pinDir(t)
	tables, prog := filepath.Join(dir, "tailcalls"), filepath.Join(dir, "prog")
	prune := func(want, left int) {
		t.Helper()
		n, err := pruneTailCalls(tables, prog, filepath.Join(dir, "absent"))
		b.must("prune", err)
		entries, err := os.ReadDir(tables)
		b.must("list tables", err)
		if n != want || len(entries) != left {
			t.Errorf("pruned %d tables, %d left; want %d and %d", n, len(entries), want, left)
		}
	}
	if n, err := pruneTailCalls(tables); n != 0 || err != nil {
		t.Errorf("no directory: pruned %d, %v", n, err)
	}
	load := func() *overlayObjects {
		t.Helper()
		spec, err := loadOverlay()
		b.must("spec", err)
		for _, m := range spec.Maps {
			m.Pinning = ebpf.PinNone
			if m.MaxEntries > 1024 {
				m.MaxEntries = 1024 // three loads at once take a lot of memory
			}
		}
		o := &overlayObjects{}
		b.must("load", spec.LoadAndAssign(o, nil))
		t.Cleanup(func() { _ = o.Close() })
		b.must("set tail calls", o.setTailCalls(tables))
		return o
	}

	// The bed's own programs are attached, the first load has not got that far.
	b.must("set tail calls", b.mgr.objs.setTailCalls(tables))
	load()
	prune(1, 1)

	// A link that outlived its interface runs nothing.
	gone := load()
	peer := b.newNS()
	b.must("return to the node", netns.Set(b.node))
	host, _ := b.veth("gone0", peer)
	b.attach(host.Attrs().Index, gone.CozyplaneFromPod, ebpf.AttachTCXIngress)
	prune(0, 2)
	b.must("delete veth", netlink.LinkDel(host))
	prune(1, 1)

	// The next load is ready for new pods, but the old programs are still attached.
	next := load()
	b.must("pin", pinProgram(next.CozyplaneFromPod, prog))
	prune(0, 2)
	b.must("swap", b.uplinkEgress.Update(next.CozyplaneFromPod))
	prune(0, 2) // from_uplink is still the old one
	b.must("swap", b.uplinkIngress.Update(next.CozyplaneFromUplink))
	prune(1, 1)
}
