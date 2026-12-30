package datapath

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// floatMoveManager is a Manager holding only the two floating maps.
func floatMoveManager(t *testing.T) *Manager {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create BPF maps")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("remove memlock: %v", err)
	}
	spec, err := loadOverlay()
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	m := &Manager{}
	for name, dst := range map[string]**ebpf.Map{
		"floating":        &m.objs.Floating,
		"floating_egress": &m.objs.FloatingEgress,
	} {
		ms := spec.Maps[name].Copy()
		ms.Pinning = ebpf.PinNone
		mp, err := ebpf.NewMap(ms)
		if err != nil {
			if errors.Is(err, unix.EPERM) {
				t.Skipf("create %s: %v", name, err)
			}
			t.Fatalf("create %s: %v", name, err)
		}
		t.Cleanup(func() { mp.Close() })
		*dst = mp
	}
	return m
}

// floatMoveEgress returns the public address vpcIP sends from, "" for none.
func floatMoveEgress(t *testing.T, m *Manager, vpcIP string, net_ uint32) string {
	t.Helper()
	vpc, err := addr128Str(vpcIP)
	if err != nil {
		t.Fatal(err)
	}
	var pub overlayAddr128
	err = m.objs.FloatingEgress.Lookup(&overlayLocalKey{Net: net_, Ip: vpc}, &pub)
	if isNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatalf("lookup egress of %s: %v", vpcIP, err)
	}
	return addr128ToIP(pub).String()
}

// floatMoveTarget returns the {VPC IP, net} publicIP delivers to.
func floatMoveTarget(t *testing.T, m *Manager, publicIP string) (string, uint32) {
	t.Helper()
	pub, err := addr128Str(publicIP)
	if err != nil {
		t.Fatal(err)
	}
	var ep overlayBridgeEp
	if err := m.objs.Floating.Lookup(&pub, &ep); err != nil {
		t.Fatalf("lookup target of %s: %v", publicIP, err)
	}
	return addr128ToIP(ep.VpcIp).String(), ep.Net
}

func floatMoveSet(t *testing.T, m *Manager, publicIP, vpcIP string, net_ uint32) {
	t.Helper()
	if err := m.SetFloating(publicIP, vpcIP, net_); err != nil {
		t.Fatalf("SetFloating(%s, %s, %d): %v", publicIP, vpcIP, net_, err)
	}
}

var floatMoveFamilies = []struct {
	name string
	p, q string // public addresses
	a, b string // VPC addresses
}{
	{"v4", "192.0.2.10", "192.0.2.11", "10.0.0.5", "10.0.0.6"},
	{"v6", "2001:db8:1::10", "2001:db8:1::11", "fd00:10::5", "fd00:10::6"},
}

func TestSetFloatingMoveDropsPreviousTargetsEgress(t *testing.T) {
	const net1, net2 = 100, 200
	for _, f := range floatMoveFamilies {
		t.Run(f.name, func(t *testing.T) {
			t.Run("move within a VPC", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.p, f.b, net1)
				if got := floatMoveEgress(t, m, f.a, net1); got != "" {
					t.Errorf("previous target still sends from %s", got)
				}
				if got := floatMoveEgress(t, m, f.b, net1); got != f.p {
					t.Errorf("new target sends from %q, want %s", got, f.p)
				}
				if ip, n := floatMoveTarget(t, m, f.p); ip != f.b || n != net1 {
					t.Errorf("inbound goes to %s/%d, want %s/%d", ip, n, f.b, net1)
				}
			})

			t.Run("move to the same VPC IP in another VPC", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.p, f.a, net2)
				if got := floatMoveEgress(t, m, f.a, net1); got != "" {
					t.Errorf("previous target still sends from %s", got)
				}
				if got := floatMoveEgress(t, m, f.a, net2); got != f.p {
					t.Errorf("new target sends from %q, want %s", got, f.p)
				}
			})

			t.Run("repeated set keeps the mapping", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.p, f.a, net1)
				if got := floatMoveEgress(t, m, f.a, net1); got != f.p {
					t.Errorf("target sends from %q, want %s", got, f.p)
				}
			})

			t.Run("previous target already has another address", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.q, f.a, net1)
				floatMoveSet(t, m, f.p, f.b, net1)
				if got := floatMoveEgress(t, m, f.a, net1); got != f.q {
					t.Errorf("previous target sends from %q, want %s", got, f.q)
				}
				if got := floatMoveEgress(t, m, f.b, net1); got != f.p {
					t.Errorf("new target sends from %q, want %s", got, f.p)
				}
			})

			t.Run("previous target gets another address afterwards", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.p, f.b, net1)
				floatMoveSet(t, m, f.q, f.a, net1)
				if got := floatMoveEgress(t, m, f.a, net1); got != f.q {
					t.Errorf("previous target sends from %q, want %s", got, f.q)
				}
			})

			t.Run("two addresses swap targets", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.q, f.b, net1)
				floatMoveSet(t, m, f.p, f.b, net1)
				floatMoveSet(t, m, f.q, f.a, net1)
				if got := floatMoveEgress(t, m, f.a, net1); got != f.q {
					t.Errorf("first target sends from %q, want %s", got, f.q)
				}
				if got := floatMoveEgress(t, m, f.b, net1); got != f.p {
					t.Errorf("second target sends from %q, want %s", got, f.p)
				}
			})

			t.Run("removal after a move leaves nothing", func(t *testing.T) {
				m := floatMoveManager(t)
				floatMoveSet(t, m, f.p, f.a, net1)
				floatMoveSet(t, m, f.p, f.b, net1)
				if err := m.DelFloating(f.p); err != nil {
					t.Fatal(err)
				}
				for _, ip := range []string{f.a, f.b} {
					if got := floatMoveEgress(t, m, ip, net1); got != "" {
						t.Errorf("%s still sends from %s", ip, got)
					}
				}
			})
		})
	}
}
