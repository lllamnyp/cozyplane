package cozyplane

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// readiness is served on a unix socket, because during a rollout two pods share the node's ports.
type readiness struct {
	serving atomic.Bool
	// noVPCs reports that the cluster has no tenant API yet. The pod is then ready with nothing to
	// serve: that API is installed after the release this pod belongs to is ready.
	noVPCs func() (bool, error)
}

func (r *readiness) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	if r.serving.Load() {
		return
	}
	if absent, err := r.noVPCs(); err != nil || !absent {
		http.Error(w, fmt.Sprintf("waiting for the cluster's state (tenant API: %v)", err), http.StatusServiceUnavailable)
	}
}

// listen serves r on the socket at path until ctx ends.
func (r *readiness) listen(ctx context.Context, path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	s := &http.Server{Handler: r, ReadHeaderTimeout: time.Second}
	go func() { _ = s.Serve(l) }()
	context.AfterFunc(ctx, func() { _ = s.Close() })
	return nil
}

// Probe asks the instance listening on the socket at path whether it is ready.
func Probe(path string) error {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	resp, err := c.Get("http://cozyplane-dns/")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("not ready: %s", b)
	}
	return nil
}
