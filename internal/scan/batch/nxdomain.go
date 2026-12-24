// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package batch

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// LookupFunc reports whether a host name resolves; it returns the error of the lookup.
type LookupFunc func(ctx context.Context, host string) error

// lookupTimeout bounds one name lookup; a lookup that times out keeps its site.
const lookupTimeout = 5 * time.Second

// LookupHost is the default LookupFunc: the system resolver, the one the scan uses.
func LookupHost(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, host)
	return err
}

// NotFound reports whether a lookup error says that the name does not exist.
func NotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// DropUnresolvable separates the sites whose name does not exist, keeping their order.
// A site is dropped only when neither the domain nor its www. name exists, which is the
// same test the scan applies (it retries the www. name when the bare one is not found).
// Any other lookup error keeps the site: only a clear "no such host" is dropped.
func DropUnresolvable(ctx context.Context, sites []Site, workers int, lookup LookupFunc) (kept, dropped []Site) {
	if workers < 1 {
		workers = 1
	}
	missing := make([]bool, len(sites))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, s := range sites {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, domain string) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := lookup(ctx, domain); !NotFound(err) {
				return
			}
			missing[i] = NotFound(lookup(ctx, "www."+domain))
		}(i, s.Domain)
	}
	wg.Wait()
	for i, s := range sites {
		if missing[i] {
			dropped = append(dropped, s)
			continue
		}
		kept = append(kept, s)
	}
	return kept, dropped
}
