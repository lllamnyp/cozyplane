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
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// The kernel empties a program array once no process and no pin holds it, even
// while attached programs still call through it. lb_prog is therefore pinned,
// so tail calls work while the agent is away.
//
// It is not pinned by name like the other maps: a load would then reuse it, and
// the programs of the previous load, still attached for a while, would call the
// new ones. A slot may have changed its meaning in between, and the maps behind
// the two may differ. Each load has its own table instead, pinned under its map
// ID, and a table goes when nothing attached uses it.

// tailCallDir holds one pinned lb_prog per load that is still in use.
func tailCallDir() string { return filepath.Join(PinRoot, "tailcalls") }

// tailCalls returns the program of every lb_prog slot.
func (o *overlayObjects) tailCalls() map[uint32]*ebpf.Program {
	return map[uint32]*ebpf.Program{
		// The two halves of LB ingress (docs/lb-ingress.md): from_uplink calls
		// the first, from_overlay the second.
		0: o.CozyplaneLbIngress,
		1: o.CozyplaneLbDsr,
		// The host firewall (docs/host-firewall.md). CFG_HF_ENABLED arms the
		// call sites.
		2: o.CozyplaneHfIngress,
		3: o.CozyplaneHfEgress,
		// VPC egress (docs/vpc-egress.md §5.2): from_pod calls vpc_egress for
		// the route decision, which hands undecided packets back to from_pod;
		// from_uplink and from_overlay call nat_reverse for packets to a NAT
		// gateway address.
		4: o.CozyplaneVpcEgress,
		5: o.CozyplaneFromPod,
		6: o.CozyplaneNatReverse,
		// VPCEndpoint (docs/vpc-endpoints.md).
		7: o.CozyplaneEndpoint,
		// A Port's packets from an address not its own (docs/vpc-egress.md §3.4).
		8: o.CozyplaneFromRouter,
		9: o.CozyplaneToRouter,
		// The cluster-egress masquerade (from_pod at the uplink).
		10: o.CozyplaneMasquerade,
	}
}

// setTailCalls fills lb_prog and pins it in dir. Call it before anything can
// attach the programs: from_pod drops what it cannot hand on.
func (o *overlayObjects) setTailCalls(dir string) error {
	for slot, prog := range o.tailCalls() {
		if err := o.LbProg.Put(slot, uint32(prog.FD())); err != nil {
			return fmt.Errorf("fill slot %d: %w", slot, err)
		}
	}
	id, err := mapID(o.LbProg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := o.LbProg.Pin(filepath.Join(dir, strconv.FormatUint(uint64(id), 10))); err != nil {
		return fmt.Errorf("pin: %w", err)
	}
	return nil
}

// PruneTailCalls unpins the tail-call tables of earlier loads that nothing uses
// any more, and returns how many. An interface whose program could not be
// swapped keeps its table.
func PruneTailCalls() (int, error) {
	return pruneTailCalls(tailCallDir(), filepath.Join(PinRoot, progPinName), filepath.Join(PinRoot, toPodPinName))
}

// pruneTailCalls keeps the tables in dir that an attached program uses, or one
// of the pinned programs, which the CNI plugin attaches to new pods.
func pruneTailCalls(dir string, pinned ...string) (int, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	used, err := mapsInUse(pinned)
	if err != nil {
		return 0, err
	}

	pruned := 0
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		m, err := ebpf.LoadPinnedMap(path, nil)
		if err != nil {
			return pruned, fmt.Errorf("open %s: %w", path, err)
		}
		id, err := mapID(m)
		_ = m.Close()
		if err != nil {
			return pruned, err
		}
		if used[id] {
			continue
		}
		if err := os.Remove(path); err != nil {
			return pruned, err
		}
		pruned++
	}
	return pruned, nil
}

// mapsInUse returns the maps of every cozyplane program that a link attaches,
// in any network namespace, and of the pinned programs. A program reached only
// by a tail call needs no look: it is in the table of its caller.
func mapsInUse(pinned []string) (map[ebpf.MapID]bool, error) {
	used := map[ebpf.MapID]bool{}
	for _, path := range pinned {
		p, err := ebpf.LoadPinnedProgram(path, nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		err = addMaps(used, p)
		_ = p.Close()
		if err != nil {
			return nil, err
		}
	}

	it := new(link.Iterator)
	defer it.Close()
	for it.Next() {
		info, err := it.Link.Info()
		if errors.Is(err, ebpf.ErrNotSupported) {
			continue // not a kind of link we make
		}
		if err != nil {
			return nil, fmt.Errorf("link %d: %w", it.ID, err)
		}
		if t := info.TCX(); t != nil && t.Ifindex == 0 {
			continue // its interface is gone, the pin keeps the link
		}
		p, err := ebpf.NewProgramFromID(info.Program)
		if errors.Is(err, os.ErrNotExist) {
			continue // no program, or detached and freed since
		}
		if err != nil {
			return nil, fmt.Errorf("program %d: %w", info.Program, err)
		}
		err = addMaps(used, p)
		_ = p.Close()
		if err != nil {
			return nil, err
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	return used, nil
}

// addMaps adds the maps of p to used if p is a cozyplane program.
func addMaps(used map[ebpf.MapID]bool, p *ebpf.Program) error {
	info, err := p.Info()
	if err != nil {
		return fmt.Errorf("program info: %w", err)
	}
	if !strings.HasPrefix(info.Name, cozyplaneProgPrefix) {
		return nil
	}
	ids, ok := info.MapIDs()
	if !ok {
		return fmt.Errorf("program %s: no map IDs (kernel too old)", info.Name)
	}
	for _, id := range ids {
		used[id] = true
	}
	return nil
}

func mapID(m *ebpf.Map) (ebpf.MapID, error) {
	info, err := m.Info()
	if err != nil {
		return 0, fmt.Errorf("map info: %w", err)
	}
	id, ok := info.ID()
	if !ok {
		return 0, fmt.Errorf("map info: no id (kernel too old)")
	}
	return id, nil
}
