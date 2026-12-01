package middle

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func httpClientForTest(t *testing.T) *http.Client {
	t.Helper()

	return http.DefaultClient
}

// TestLiveMiddleHandshake dials a real Telegram middle proxy and
// performs the nonce + handshake exchange. It does NOT need a real
// adtag: the handshake happens before any ProxyRequest is sent.
//
// It only runs when MTG_ADTAG_LIVE_TEST=1, because it needs
// internet access to core.telegram.org and to Telegram's middle
// proxies. Run it like:
//
//	MTG_ADTAG_LIVE_TEST=1 go test -run TestLiveMiddleHandshake -v ./mtglib/internal/middle/
func TestLiveMiddleHandshake(t *testing.T) {
	if os.Getenv("MTG_ADTAG_LIVE_TEST") != "1" {
		t.Skip("live test: set MTG_ADTAG_LIVE_TEST=1 to run")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	discovery := NewDiscovery(nil, nil)

	// Use the default HTTP client for the live fetch; discovery
	// needs a non-nil client for Fetch.
	discovery.http = httpClientForTest(t)

	require.NoError(t, discovery.Fetch(ctx))
	require.NotEmpty(t, discovery.Secret())
	require.NotEmpty(t, discovery.GetAddresses(2))

	conn, err := Dial(ctx, testDialer{}, discovery, DialOptions{
		DC:           2,
		ConnID:       NewConnID(),
		ClientIPPort: IPPort(net.ParseIP("203.0.113.10").To16(), 12345),
		OurIPPort:    IPPort(net.ParseIP("198.51.100.20").To16(), 443),
		AdTag:        []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
	})
	require.NoError(t, err)
	require.NotEmpty(t, conn.Address())

	t.Logf("handshake with middle proxy %s succeeded", conn.Address())

	require.NoError(t, conn.Close())
}
