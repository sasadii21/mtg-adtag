package middle

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ProxyConfigURLv4 / ProxyConfigURLv6 list the middle-proxy
	// addresses per DC. ProxySecretURL returns the raw proxy secret
	// (128 bytes at the time of writing) used for the nonce exchange
	// and cipher derivation.
	ProxyConfigURLv4 = "https://core.telegram.org/getProxyConfig"
	ProxyConfigURLv6 = "https://core.telegram.org/getProxyConfigV6"
	ProxySecretURL   = "https://core.telegram.org/getProxySecret"

	// DiscoveryUpdateEach is how often the middle-proxy list and
	// secret are refreshed, matching mtg v1's hourly update.
	DiscoveryUpdateEach = time.Hour
)

var proxyConfigLineRe = regexp.MustCompile(`^\s*proxy_for\s+(-?\d+)\s+(\S+?);\s*$`)

// Logger is the minimal logging interface the middle package needs.
// mtglib.Logger satisfies it.
type Logger interface {
	Info(msg string)
	WarningError(msg string, err error)
}

// Discovery fetches and caches the middle-proxy addresses and secret
// from Telegram. It is safe for concurrent use. Fetching happens in
// the background (Run) and on demand (Fetch / Ensure); a failed
// refresh never discards the last good data.
type Discovery struct {
	http   *http.Client
	logger Logger

	mu        sync.RWMutex
	secret    []byte
	addresses map[int][]string // DC -> ["ip:port", ...], DC may be negative (media DCs)

	ctxCancel context.CancelFunc
	wg        sync.WaitGroup
}

// NewDiscovery creates a Discovery that fetches over http. If logger
// is nil, logging is dropped.
func NewDiscovery(httpClient *http.Client, logger Logger) *Discovery {
	if logger == nil {
		logger = noopLogger{}
	}

	return &Discovery{
		http:      httpClient,
		logger:    logger,
		addresses: map[int][]string{},
	}
}

type noopLogger struct{}

func (noopLogger) Info(string)                {}
func (noopLogger) WarningError(string, error) {}

// Run starts the background refresh loop: it fetches immediately,
// then once per DiscoveryUpdateEach, until ctx is done. It never
// blocks the caller.
func (d *Discovery) Run(ctx context.Context) {
	ctx, d.ctxCancel = context.WithCancel(ctx)

	d.wg.Go(func() {
		ticker := time.NewTicker(DiscoveryUpdateEach)
		defer ticker.Stop()

		for {
			d.logger.Info("middle proxy discovery: start update")

			if err := d.Fetch(ctx); err != nil {
				d.logger.WarningError("middle proxy discovery: cannot update", err)
			} else {
				d.logger.Info("middle proxy discovery: updated")
			}

			select {
			case <-ctx.Done():
				d.logger.Info("middle proxy discovery: stop updating")

				return
			case <-ticker.C:
			}
		}
	})
}

// Wait blocks until the background refresh loop has stopped.
func (d *Discovery) Wait() {
	d.wg.Wait()
}

// Stop cancels the background refresh loop.
func (d *Discovery) Stop() {
	if d.ctxCancel != nil {
		d.ctxCancel()
	}
}

// Fetch downloads the proxy secret and both proxy configs and, on
// success, atomically replaces the cached data.
func (d *Discovery) Fetch(ctx context.Context) error {
	secret, err := d.fetchBytes(ctx, ProxySecretURL)
	if err != nil {
		return fmt.Errorf("cannot fetch proxy secret: %w", err)
	}

	v4, err := d.fetchConfig(ctx, ProxyConfigURLv4)
	if err != nil {
		return fmt.Errorf("cannot fetch proxy config: %w", err)
	}

	v6, err := d.fetchConfig(ctx, ProxyConfigURLv6)
	if err != nil {
		return fmt.Errorf("cannot fetch proxy config v6: %w", err)
	}

	merged := map[int][]string{}

	for dc, addrs := range v4 {
		merged[dc] = append(merged[dc], addrs...)
	}

	for dc, addrs := range v6 {
		merged[dc] = append(merged[dc], addrs...)
	}

	d.mu.Lock()
	d.secret = secret
	d.addresses = merged
	d.mu.Unlock()

	return nil
}

// Ensure fetches once if no data has been cached yet.
func (d *Discovery) Ensure(ctx context.Context) error {
	d.mu.RLock()
	ready := len(d.secret) > 0 && len(d.addresses) > 0
	d.mu.RUnlock()

	if ready {
		return nil
	}

	return d.Fetch(ctx)
}

// Secret returns the cached middle-proxy secret.
func (d *Discovery) Secret() []byte {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return d.secret
}

// GetAddresses returns a shuffled copy of the cached middle-proxy
// addresses for dc. It tries the exact DC first, then its absolute
// value, then the default DC 2, mirroring v1's fallback to the
// default DC when a DC has no entry.
func (d *Discovery) GetAddresses(dc int) []string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	for _, candidate := range []int{dc, -dc, 2, -2} {
		if addrs, ok := d.addresses[candidate]; ok && len(addrs) > 0 {
			out := append([]string(nil), addrs...)
			rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

			return out
		}
	}

	return nil
}

// SetForTest replaces the cached data. It exists for tests and for
// offline use; production code uses Fetch.
func (d *Discovery) SetForTest(secret []byte, addresses map[int][]string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.secret = secret
	d.addresses = addresses
}

func (d *Discovery) fetchBytes(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := d.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot perform request: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		return nil, fmt.Errorf("unexpected status code from %s: %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("cannot read response: %w", err)
	}

	return data, nil
}

func (d *Discovery) fetchConfig(ctx context.Context, url string) (map[int][]string, error) {
	data, err := d.fetchBytes(ctx, url)
	if err != nil {
		return nil, err
	}

	return ParseProxyConfig(string(data)), nil
}

// ParseProxyConfig parses a getProxyConfig document:
//
//	# comment
//	default 2;
//	proxy_for 1 149.154.175.50:8888;
//	proxy_for -2 [2001:67c:04e8:f002::a]:80;
//
// Lines that do not match are ignored, as in mtg v1.
func ParseProxyConfig(data string) map[int][]string {
	out := map[int][]string{}
	scanner := bufio.NewScanner(strings.NewReader(data))

	for scanner.Scan() {
		matches := proxyConfigLineRe.FindStringSubmatch(scanner.Text())
		if len(matches) != 3 {
			continue
		}

		dc, err := strconv.Atoi(matches[1])
		if err != nil {
			continue
		}

		out[dc] = append(out[dc], matches[2])
	}

	return out
}
