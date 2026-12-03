package middle

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"

	"github.com/9seconds/mtg/v2/essentials"
)

// Dialer dials TCP connections to middle proxies. mtglib.Network
// satisfies this interface; keeping it small avoids an import cycle
// between mtglib and this package.
type Dialer interface {
	Dial(network, address string) (essentials.Conn, error)
}

// DialOptions carries the per-client data for one middle-proxy
// connection.
type DialOptions struct {
	// DC is the Telegram DC the client asked for (may be negative
	// for a media DC).
	DC int
	// ConnID is the 8-byte logical connection id, random per client
	// connection. It lets the middle proxy tell logical connections
	// apart on one TCP connection.
	ConnID [8]byte
	// ClientIPPort and OurIPPort are the 20-byte IP:port blobs
	// (see IPPort) of the client and of this proxy.
	ClientIPPort []byte
	OurIPPort    []byte
	// AdTag is the promoted-channel tag, as raw bytes.
	AdTag []byte
}

// NewConnID returns a random 8-byte connection id.
func NewConnID() [8]byte {
	var id [8]byte

	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}

	return id
}

// Conn is one established connection to a Telegram middle proxy:
// the MTProto RPC handshake has already been done and the stream is
// ciphered. It speaks ProxyRequest / ProxyResponse frames.
type Conn struct {
	frame *mtprotoFrame
	raw   essentials.Conn

	connID       [8]byte
	clientIPPort []byte
	ourIPPort    []byte
	adTag        []byte

	// address is the middle-proxy address this connection uses,
	// for logging / events.
	address string
}

// Address returns the middle-proxy address in use.
func (c *Conn) Address() string {
	return c.address
}

// Dial opens a connection to a middle proxy for dc and performs the
// MTProto RPC handshake (nonce, then handshake), ported from mtg v1
// (mtproto.TelegramProtocol). It tries each discovered address in
// turn until one works.
//
// The dialed connection is a plain TCP connection: the middle-proxy
// protocol does its own framing and encryption on top of it, it does
// NOT use the obfuscated2 handshake that direct DC connections use.
func Dial(ctx context.Context, dialer Dialer, discovery *Discovery, opts DialOptions) (*Conn, error) {
	if err := discovery.Ensure(ctx); err != nil {
		return nil, fmt.Errorf("cannot discover middle proxies: %w", err)
	}

	secret := discovery.Secret()
	if len(secret) == 0 {
		return nil, fmt.Errorf("middle proxy secret is empty")
	}

	addresses := discovery.GetAddresses(opts.DC)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("no middle proxy addresses for DC %d", opts.DC)
	}

	var lastErr error

	for _, addr := range addresses {
		conn, err := dialMiddle(ctx, dialer, addr, secret)
		if err != nil {
			lastErr = err

			continue
		}

		return &Conn{
			frame:        conn.frame,
			raw:          conn.raw,
			connID:       opts.ConnID,
			clientIPPort: opts.ClientIPPort,
			ourIPPort:    opts.OurIPPort,
			adTag:        opts.AdTag,
			address:      addr,
		}, nil
	}

	return nil, fmt.Errorf("cannot dial any middle proxy for DC %d: %w", opts.DC, lastErr)
}

type dialedConn struct {
	frame *mtprotoFrame
	raw   essentials.Conn
}

func dialMiddle(ctx context.Context, dialer Dialer, addr string, secret []byte) (*dialedConn, error) {
	raw, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot dial middle proxy %s: %w", addr, err)
	}

	// The nonce exchange runs over plain MTProto frames with
	// sequence number -2.
	nonceFrame := NewMTProtoFrame(raw, SeqNoNonce)

	nonceReq, err := NewNonceRequest(secret)
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, err
	}

	if err := nonceFrame.Write(nonceReq.Bytes()); err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot send nonce request to %s: %w", addr, err)
	}

	nonceRespData, err := nonceFrame.Read()
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot read nonce response from %s: %w", addr, err)
	}

	nonceResp, err := NewNonceResponse(nonceRespData)
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot parse nonce response from %s: %w", addr, err)
	}

	if err := nonceResp.Valid(nonceReq); err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("invalid nonce response from %s: %w", addr, err)
	}

	// From here on the stream is AES-CBC ciphered with keys derived
	// from the nonce exchange, and frames use sequence number -1
	// for the handshake, then 0, 1, 2, ... for ProxyRequests.
	ciphered, err := newMiddleProxyCipher(raw, nonceReq, nonceResp, secret)
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot build middle proxy cipher for %s: %w", addr, err)
	}

	frame := NewMTProtoFrame(ciphered, SeqNoHandshake)

	if err := frame.Write(HandshakeRequest); err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot send handshake request to %s: %w", addr, err)
	}

	handshakeRespData, err := frame.Read()
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot read handshake response from %s: %w", addr, err)
	}

	handshakeResp, err := NewHandshakeResponse(handshakeRespData)
	if err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("cannot parse handshake response from %s: %w", addr, err)
	}

	if err := handshakeResp.Valid(); err != nil {
		raw.Close() //nolint: errcheck

		return nil, fmt.Errorf("invalid handshake response from %s: %w", addr, err)
	}

	return &dialedConn{frame: frame, raw: raw}, nil
}

// WritePacket wraps one client packet in a ProxyRequest and sends
// it. quick marks a quick-ack packet, as read from the client.
func (c *Conn) WritePacket(packet []byte, quick bool) error {
	return c.WriteStreamPacket(c.connID, c.clientIPPort, c.ourIPPort, c.adTag, packet, quick)
}

// WriteStreamPacket wraps one client packet in a ProxyRequest for
// the given logical connection and sends it over this middle-proxy
// connection. It is how multiplexed streams write: several streams
// share one Conn, each with its own ConnID and addresses, and their
// writes are serialized by the frame's write lock. WritePacket is
// the dedicated-connection convenience wrapper around it.
func (c *Conn) WriteStreamPacket(connID [8]byte, clientIPPort, ourIPPort, adTag, packet []byte, quick bool) error {
	flags := BaseProxyRequestFlags()

	if quick {
		flags |= ProxyRequestFlagsQuickAck
	}

	if bytes.HasPrefix(packet, ProxyRequestFlagsEncryptedPrefix[:]) {
		flags |= ProxyRequestFlagsEncrypted
	}

	return c.frame.Write(BuildProxyRequest(flags, connID, clientIPPort, ourIPPort, adTag, packet))
}

// WritePong answers a ping from the middle proxy. A pong is a raw
// MTProto frame payload, not a ProxyRequest.
func (c *Conn) WritePong(pingID uint64) error {
	return c.frame.Write(BuildPong(pingID))
}

// ReadResponse reads and parses one ProxyResponse from the middle
// proxy.
func (c *Conn) ReadResponse() (*ProxyResponse, error) {
	data, err := c.frame.Read()
	if err != nil {
		return nil, err
	}

	return ParseProxyResponse(data)
}

// Close closes the underlying connection.
func (c *Conn) Close() error {
	return c.raw.Close()
}
