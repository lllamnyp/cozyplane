package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// newNetns creates an empty network namespace; it lives as long as its handle.
func newNetns(t *testing.T) ns.NetNS {
	t.Helper()
	type result struct {
		ns  ns.NetNS
		err error
	}
	ch := make(chan result)
	go func() {
		// Never unlocked: the runtime discards the thread with the goroutine.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ch <- result{err: err}
			return
		}
		n, err := ns.GetNS(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		ch <- result{n, err}
	}()
	r := <-ch
	if errors.Is(r.err, unix.EPERM) {
		t.Skip("needs root to create a network namespace")
	}
	if r.err != nil {
		t.Fatalf("create netns: %v", r.err)
	}
	t.Cleanup(func() { _ = r.ns.Close() })
	return r.ns
}

// nsPath names the namespace by its handle: the thread behind Path is gone.
func nsPath(n ns.NetNS) string { return fmt.Sprintf("/proc/self/fd/%d", n.Fd()) }

// newPodNetns returns a pod netns whose eth0 carries vpcIP, wired by the plugin's own code. lo is left down.
func newPodNetns(t *testing.T, vpcIP string) ns.NetNS {
	t.Helper()
	host, pod := newNetns(t), newNetns(t)
	if err := pod.Do(func(ns.NetNS) error {
		if err := createVeth(contVethName, "host0", 1400, host); err != nil {
			return err
		}
		_, err := configurePodIface([]net.IP{net.ParseIP(vpcIP)}, nil)
		return err
	}); err != nil {
		t.Fatalf("set up the pod netns: %v", err)
	}
	return pod
}

// echoSelf listens on every address and sends a byte to dst and back, all in the current netns.
func echoSelf(network, dst string) error {
	var port string
	if network == "tcp" {
		l, err := net.Listen(network, ":0")
		if err != nil {
			return err
		}
		defer l.Close()
		_, port, _ = net.SplitHostPort(l.Addr().String())
		go func() {
			if c, err := l.Accept(); err == nil {
				_, _ = io.CopyN(c, c, 1)
				_ = c.Close()
			}
		}()
	} else {
		l, err := net.ListenPacket(network, ":0")
		if err != nil {
			return err
		}
		defer l.Close()
		_, port, _ = net.SplitHostPort(l.LocalAddr().String())
		go func() {
			b := make([]byte, 1)
			if _, from, err := l.ReadFrom(b); err == nil {
				_, _ = l.WriteTo(b, from)
			}
		}()
	}
	c, err := net.DialTimeout(network, net.JoinHostPort(dst, port), time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err = io.ReadFull(c, make([]byte, 1))
	return err
}

// sourceFor is the source address the kernel picks for dst.
func sourceFor(dst string) (string, error) {
	c, err := net.Dial("udp", net.JoinHostPort(dst, "9"))
	if err != nil {
		return "", err
	}
	defer c.Close()
	src, _, err := net.SplitHostPort(c.LocalAddr().String())
	return src, err
}

func TestVPCPodReachesItselfByFabricIP(t *testing.T) {
	for _, tc := range []struct {
		name, vpcIP, fabricIP, off string
		cidrs                      []string
	}{
		{"v4", "10.90.0.5", "10.244.3.7", "10.90.0.6", []string{"10.90.0.0/24"}},
		{"v6", "fd90::5", "fd00:10:244::7", "fd90::6", []string{"fd90::/64"}},
		{"v6 VPC, v4 fabric", "fd90::5", "10.244.3.7", "fd90::6", []string{"fd90::/64"}},
		{"v4 VPC, v6 fabric", "10.90.0.5", "fd00:10:244::7", "10.90.0.6", []string{"10.90.0.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := newPodNetns(t, tc.vpcIP)
			// Twice: a repeated ADD must not fail.
			for range 2 {
				if err := addFabricLocalRoute(nsPath(pod), net.ParseIP(tc.fabricIP), tc.cidrs); err != nil {
					t.Fatal(err)
				}
			}
			if err := pod.Do(func(ns.NetNS) error {
				networks := []string{"tcp"}
				if !isV6(net.ParseIP(tc.fabricIP)) {
					// An IPv6 server that does not pin its reply's source answers from another address of the pod.
					networks = append(networks, "udp")
				}
				for _, network := range networks {
					if err := echoSelf(network, tc.fabricIP); err != nil {
						t.Errorf("%s to the pod's own fabric IP: %v", network, err)
					}
				}
				if src, err := sourceFor(tc.off); err != nil || src != tc.vpcIP {
					t.Errorf("source for %s = %s (%v), want the VPC IP %s", tc.off, src, err, tc.vpcIP)
				}
				addrs, err := net.InterfaceAddrs()
				if err != nil {
					return err
				}
				if slices.ContainsFunc(addrs, func(a net.Addr) bool { return strings.HasPrefix(a.String(), tc.fabricIP+"/") }) {
					t.Errorf("the fabric IP is configured on an interface: %v", addrs)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A fabric IP inside a range of the pod's VPCs may be another pod's VPC IP there.
func TestFabricIPInsideAVPCRangeStaysWithTheVPC(t *testing.T) {
	pod := newPodNetns(t, "10.244.0.5")
	fabricIP := net.ParseIP("10.244.3.7")
	if err := addFabricLocalRoute(nsPath(pod), fabricIP, []string{"10.90.0.0/24", "10.244.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	if err := pod.Do(func(ns.NetNS) error {
		routes, err := netlink.RouteGet(fabricIP)
		if err != nil {
			return err
		}
		if len(routes) != 1 || routes[0].Type == unix.RTN_LOCAL || !routes[0].Gw.Equal(podGateway(fabricIP)) {
			t.Errorf("the address does not leave through the gateway: %v", routes)
		}
		if _, err := net.Listen("tcp", "10.244.3.7:0"); !errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Errorf("listen on the address: %v, want EADDRNOTAVAIL", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
