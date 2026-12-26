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

package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lllamnyp/cozyplane/datapath"
)

const (
	snatSweepEvery    = 30 * time.Second
	snatPressureEvery = 2 * time.Second
	// A sweep out of turn comes no sooner than this many times the last one's
	// duration after it.
	snatPressureShare = 10
)

type snatMetricsSnapshot struct {
	sweep   datapath.SNATSweep
	drops   map[string]uint64
	evicted uint64
}

var snatMetrics atomic.Pointer[snatMetricsSnapshot]

// runSNATSweeper frees the ports of finished flows until ctx ends. It
// runs in every --masquerade mode: a node that switched away still has flows to
// drain.
func runSNATSweeper(ctx context.Context, log *slog.Logger, mgr *datapath.Manager) error {
	s, noConntrack, err := datapath.NewSNATSweeper(mgr)
	if err != nil {
		return err
	}
	if noConntrack != nil {
		log.Warn("no conntrack: idle timeouts alone decide when a flow is over", "err", noConntrack)
	}
	go func() {
		var dropped, evicted uint64
		var warned, warnedSource string
		var rest time.Time
		pass := func() {
			began := time.Now()
			res, err := s.Sweep()
			rest = time.Now().Add(snatPressureShare * time.Since(began))
			if err != nil {
				log.Error("sweep source ports", "err", err)
				return
			}
			drops, err := mgr.SNATDrops()
			if err != nil {
				log.Error("read source port counters", "err", err)
				return
			}
			evicted += uint64(res.Evicted)
			snatMetrics.Store(&snatMetricsSnapshot{sweep: res, drops: drops, evicted: evicted})
			if res.Evicted > 0 {
				log.Warn("ended flows early to make room for new ones", "count", res.Evicted)
			}
			switch {
			case res.Taken*10 < res.Limit*8:
				warned = ""
			case warned != res.Busiest:
				warned = res.Busiest
				log.Warn("source ports towards a destination are running out",
					"destination", res.Busiest, "taken", res.Taken, "of", res.Limit)
			}
			switch {
			case res.SourceFlows*10 < datapath.SNATSourceFlows*8:
				warnedSource = ""
			case warnedSource != res.Source:
				warnedSource = res.Source
				log.Warn("a client is close to the limit of flows per source",
					"source", res.Source, "flows", res.SourceFlows, "of", datapath.SNATSourceFlows)
			}
			if res.Unsure > 0 {
				log.Warn("conntrack gave no answer about quiet flows: they stay for now", "count", res.Unsure)
			}
		}
		pass()
		sweep := time.NewTicker(snatSweepEvery)
		pressure := time.NewTicker(snatPressureEvery)
		defer sweep.Stop()
		defer pressure.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sweep.C:
				pass()
			case <-pressure.C:
				drops, err := mgr.SNATDrops()
				if err != nil {
					continue
				}
				var n uint64
				for _, c := range drops {
					n += c
				}
				if n > dropped && time.Now().After(rest) {
					dropped = n
					pass()
				}
			}
		}
	}()
	return nil
}

// writeSNATMetrics renders the source port metrics.
func writeSNATMetrics(b *strings.Builder, node string) {
	s := snatMetrics.Load()
	if s == nil {
		return
	}
	fmt.Fprintf(b, "# HELP cozyplane_snat_flows Flows holding a source port of this node, by table; legacy ones are those of an older agent.\n# TYPE cozyplane_snat_flows gauge\n")
	for _, t := range []struct {
		name  string
		flows int
	}{{"masquerade", s.sweep.Masquerade}, {"bridge", s.sweep.Bridge}, {"legacy", s.sweep.Legacy}} {
		fmt.Fprintf(b, "cozyplane_snat_flows{node=%q,table=%q} %d\n", node, t.name, t.flows)
	}
	fmt.Fprintf(b, "# HELP cozyplane_snat_busiest_destination_ratio Share of its source ports taken by the destination closest to running out (this node).\n# TYPE cozyplane_snat_busiest_destination_ratio gauge\n")
	fmt.Fprintf(b, "cozyplane_snat_busiest_destination_ratio{node=%q} %.4f\n", node, float64(s.sweep.Taken)/float64(s.sweep.Limit))
	fmt.Fprintf(b, "# HELP cozyplane_snat_busiest_source_ratio Share of the flows one client may have taken by the client with the most (this node).\n# TYPE cozyplane_snat_busiest_source_ratio gauge\n")
	fmt.Fprintf(b, "cozyplane_snat_busiest_source_ratio{node=%q} %.4f\n", node, float64(s.sweep.SourceFlows)/datapath.SNATSourceFlows)
	fmt.Fprintf(b, "# HELP cozyplane_snat_evictions_total Flows ended early to make room for new ones (this node).\n# TYPE cozyplane_snat_evictions_total counter\n")
	fmt.Fprintf(b, "cozyplane_snat_evictions_total{node=%q} %d\n", node, s.evicted)
	fmt.Fprintf(b, "# HELP cozyplane_snat_drops_total Packets of new flows dropped, by reason (this node).\n# TYPE cozyplane_snat_drops_total counter\n")
	for reason, c := range s.drops {
		fmt.Fprintf(b, "cozyplane_snat_drops_total{node=%q,reason=%q} %d\n", node, reason, c)
	}
}
