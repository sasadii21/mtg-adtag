// Package middle implements the Telegram "middle proxy" (promoted
// channel / adtag) protocol, ported from mtg v1 to the mtg v2 codebase.
//
// This is an EXPERIMENTAL fork addition. Upstream mtg v2 deliberately
// removed adtag support; see ADTAG_V2.md in the repository root.
//
// How it works (v1 behaviour, preserved here):
//
//  1. When an adtag is configured, mtg does NOT dial a Telegram DC
//     directly. It dials a Telegram middle proxy whose address comes
//     from https://core.telegram.org/getProxyConfig[ V6], using the
//     proxy secret from https://core.telegram.org/getProxySecret.
//  2. Over that plain TCP connection it performs the MTProto RPC
//     handshake: a nonce exchange (SeqNo -2) and a handshake exchange
//     (SeqNo -1), both wrapped in MTProto frames. The frames after
//     the nonce are encrypted with an AES-CBC cipher whose keys are
//     derived from the nonces, the timestamps, the local/remote
//     IP:port pairs and the proxy secret.
//  3. Each client packet is then wrapped in a ProxyRequest RPC frame
//     (tag 0x36cef1ee, flags HAS_AD_TAG|MAGIC|EXT_MODE_2 plus the
//     connection-type flags, the logical ConnID, client/our IP:port
//     and the adtag itself) and sent inside an MTProto frame.
//     Replies come back as ProxyResponse frames (ProxyAns,
//     SimpleAck or CloseExt) and are unwrapped back to the client.
//
// Design differences from v1:
//
//   - v1 multiplexed up to 50 client connections over one middle-proxy
//     TCP connection via its hub/ package. This port does the same
//     via middle.Pool: up to DefaultMaxStreamsPerConnection (50)
//     client streams share one middle-proxy TCP connection, and
//     ProxyResponses are routed back to their stream by the ConnID
//     every response carries. That cuts the RPC handshakes and the
//     TCP connections to Telegram roughly 50-fold under load — the
//     main CPU cost of adtag mode — while keeping the v2 byte-stream
//     relay architecture untouched for the direct path. One stream
//     closing never affects the others; if the shared connection
//     dies, its streams fail and new clients get a fresh one.
//   - v1 supported abridged / intermediate / intermediate-secure
//     client transports. v2 only ever negotiates the padded
//     intermediate transport (connection type 0xdddddddd) over
//     FakeTLS, so the client-side packet framing in this package only
//     implements padded intermediate.
//   - Frame padding: v1 padded every MTProto frame to a multiple of
//     16 bytes, including the plaintext nonce frame. This port does
//     not: the nonce frame is sent unpadded (44 bytes) and the
//     16-byte padding is applied only inside the AES-CBC layer, so
//     the pad bytes are encrypted along with the frame. Padding a
//     plaintext frame would leave stray bytes in the stream at the
//     moment it switches to CBC and corrupt the first cipher block;
//     the telemt implementation does it this way too, and the
//     server's own nonce responses are unpadded. Encrypted frames
//     still arrive 16-byte aligned, and their trailing pad bytes are
//     skipped by the frame reader as leading padding words.
//
// Nothing in this package is used unless an adtag is configured; the
// direct path in mtglib.Proxy is unchanged when it is empty.
package middle
