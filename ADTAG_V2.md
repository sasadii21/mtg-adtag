# AdTag (promoted channel) support on mtg v2 — EXPERIMENTAL fork

Upstream mtg v2 deliberately removed adtag support. This fork adds it
back, ported from mtg v1. It is **experimental**: the protocol path is
covered by unit tests and a fake-server end-to-end test, but it has
**not yet been verified against a real Telegram middle proxy**
(see "Not yet tested live").

## What was added

- `mtglib/internal/middle/` — the middle-proxy protocol, ported from
  v1: discovery of middle-proxy addresses and the proxy secret from
  `https://core.telegram.org/getProxyConfig[ V6]` and
  `.../getProxySecret` (hourly refresh), the MTProto RPC nonce
  (-2) and handshake (-1) exchanges with AES-CBC keys derived from
  the nonces, timestamps, IP:port pairs and the secret, and
  ProxyRequest / ProxyResponse framing (ProxyAns, SimpleAck,
  CloseExt, ping/pong).
- `mtglib.Proxy`: when an adtag is set, a client connection is served
  through a middle proxy instead of a direct DC dial. When no adtag
  is set, mtg behaves exactly like upstream v2.
- Config: `adtag = "<hex>"` in the TOML config, or `--adtag <hex>`
  for `mtg simple-run`. `mtg doctor` gained an AdTag section.
- See `example.config.toml` and `mtglib/internal/middle/doc.go`.

## Design decisions

- **Multiplexing over shared middle connections.** Like v1's hub/,
  up to 50 client streams share one middle-proxy TCP connection
  (`mtglib/internal/middle/pool.go`, `DefaultMaxStreamsPerConnection
  = 50`). A new client attaches to the least-loaded connection with
  room; only when every connection is full is a new one dialed, so
  ~450 concurrent clients need ~9 RPC handshakes and ~9 TCP
  connections to Telegram instead of ~450 of each. Replies are
  routed back to their stream by the ConnID every ProxyResponse
  carries (ProxyAns, SimpleAck, CloseExt). One stream closing never
  affects the others; if a shared connection dies, its streams fail
  and new clients get a fresh one. Shared connections live at most
  one hour (v1's TTL) and are dropped once empty.
- **Packet vs stream.** v2's direct path is a byte-stream relay; the
  middle-proxy path is packet-based by nature (each client packet is
  wrapped in a ProxyRequest and replies are unwrapped). The two paths
  are separate: the FakeTLS / domain-fronting / Doppelganger /
  obfuscated handshake in front of the client is unchanged, and only
  the upstream side switches from "dial DC + relay bytes" to
  "dial middle proxy + pump packets".
- **Padded intermediate only.** v2 only negotiates the padded
  intermediate client transport (connection type `0xdddddddd`), so
  only that framing is implemented on the client side.
- **Frame padding lives in the encryption layer.** The MTProto nonce
  frame is sent unpadded (44 bytes); 16-byte padding is applied only
  inside AES-CBC, so the pad bytes are encrypted along with the
  frame. Padding a plaintext frame would leave stray bytes in the
  stream when it switches to CBC and corrupt the first cipher block.

## Configuration

Get your adtag from **@MTProxybot** (a hex string, usually 32 hex
characters = 16 bytes) and add it to the config:

```toml
secret = "ee...."
adtag  = "0123456789abcdef0123456789abcdef"

# Required for adtag mode: your server's public IP, so the middle
# proxy can derive the cipher keys for your address.
public-ipv4 = "203.0.113.10"
# public-ipv6 = "2001:db8::1"
```

Requirements: a **real adtag**, a **public IP** (set
`public-ipv4`/`public-ipv6`; auto-detection is attempted otherwise),
and an **accurate clock** (NTP) — the handshake carries a unix
timestamp and fails with a skewed clock.

## Run / build

```sh
# from the repo root
go build -o mtg .
./mtg run config.toml
./mtg simple-run 0.0.0.0:443 <secret> --adtag <hex>
./mtg doctor config.toml        # includes an AdTag section

# docker (builds this fork; there is no published image for it)
docker build -t mtg-adtag .
docker run --rm -p 443:443 -v $PWD/config.toml:/config/config.toml mtg-adtag
```

## Not yet tested live

What was verified here: `go build ./...`, `go vet ./...`, and the
unit tests (`go test ./mtglib/... ./internal/config/ ...`), including
an end-to-end pump test against a fake middle proxy in
`mtglib/internal/middle/middle_test.go`.

What was **not** verified: a real handshake with a Telegram middle
proxy, a real adtag, and a real Telegram client connecting through
the proxy. That needs a server with a public IP, an accurate clock,
a real adtag from @MTProxybot, and outbound TCP to Telegram
(`149.154.0.0/16`, port 8888/443). To run it:

```sh
MTG_ADTAG_LIVE_TEST=1 go test -run TestLiveMiddleHandshake -v ./mtglib/internal/middle/
```

That test fetches the real proxy secret/config, dials a real middle
proxy and asserts the nonce + handshake exchange succeeds. It needs
no adtag (the handshake does not carry one), only network access to
Telegram.
