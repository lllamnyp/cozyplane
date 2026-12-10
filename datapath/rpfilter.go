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
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// rpFilterInterval bounds how long a host's rewrite of rp_filter stands. A
// new VPC pod cannot ARP its gateway until its veth is back at 0.
const rpFilterInterval = time.Second

// RunRPFilterGuard keeps rp_filter at 0 on cozyplane's devices until ctx ends.
//
// Writing it once is not enough: where udev runs systemd-sysctl for every new
// interface, a net.ipv4.conf.*.rp_filter glob (systemd's own default sets 2)
// lands after the agent's or the CNI's write. None of these devices has an
// IPv4 address, and the kernel then fails even the loose check for a source
// that is not routed back through the device. That drops the decapsulated
// default-network traffic from_overlay hands to the kernel, and a VPC pod's
// ARP for 169.254.1.1 on its veth: the request carries the pod's VPC IP,
// which has no route back through the veth.
func RunRPFilterGuard(ctx context.Context, log *slog.Logger) {
	tick := time.NewTicker(rpFilterInterval)
	defer tick.Stop()
	lastErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		fixed, err := reassertRPFilter()
		if len(fixed) > 0 {
			log.Info("reset rp_filter to 0 after the host changed it", "devices", fixed)
		}
		// Once per distinct failure, not once a second.
		msg := ""
		if err != nil {
			msg = err.Error()
			if msg != lastErr {
				log.Warn("reassert rp_filter", "err", err)
			}
		}
		lastErr = msg
	}
}

// reassertRPFilter writes 0 wherever it reads otherwise on all (the kernel
// enforces the larger of it and the device's own value), the Geneve device
// and every cozyplane host veth, and returns the devices it rewrote.
func reassertRPFilter() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(procSysRoot, "net/ipv4/conf"))
	if err != nil {
		return nil, err
	}
	var fixed []string
	var errs []error
	for _, e := range entries {
		dev := e.Name()
		if dev != "all" && dev != GeneveDevice && !strings.HasPrefix(dev, podVethPrefix) && !strings.HasPrefix(dev, gwVethPrefix) {
			continue
		}
		key := "net/ipv4/conf/" + dev + "/rp_filter"
		cur, err := os.ReadFile(filepath.Join(procSysRoot, key))
		if err == nil && strings.TrimSpace(string(cur)) != "0" {
			err = WriteProcSys(key, "0")
			if err == nil {
				fixed = append(fixed, dev)
			}
		}
		// A pod's veth may go away between the listing and the read or write.
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return fixed, errors.Join(errs...)
}
