package middle

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// RPC constants for the MTProto middle-proxy protocol, copied from
// mtg v1 (mtproto/rpc). SeqNo values are the MTProto frame sequence
// numbers used for the nonce (-2) and handshake (-1) exchanges.
const (
	SeqNoNonce     int32 = -2
	SeqNoHandshake int32 = -1
)

var (
	TagCloseExt     = []byte{0xa2, 0x34, 0xb6, 0x5e}
	TagProxyAns     = []byte{0x0d, 0xda, 0x03, 0x44}
	TagSimpleAck    = []byte{0x9b, 0x40, 0xac, 0x3b}
	TagHandshake    = []byte{0xf5, 0xee, 0x82, 0x76}
	TagNonce        = []byte{0xaa, 0x87, 0xcb, 0x7a}
	TagProxyRequest = []byte{0xee, 0xf1, 0xce, 0x36}
	TagPing         = []byte{0xdf, 0xa2, 0x30, 0x57}
	TagPong         = []byte{0xa7, 0xea, 0x30, 0x84}

	NonceCryptoAES = []byte{0x01, 0x00, 0x00, 0x00}

	HandshakeFlags = []byte{0x00, 0x00, 0x00, 0x00}

	ProxyRequestExtraSize = []byte{0x18, 0x00, 0x00, 0x00}
	ProxyRequestProxyTag  = []byte{0xae, 0x26, 0x1e, 0xdb}

	HandshakeSenderPID = []byte("IPIPPRPDTIME")
	HandshakePeerPID   = []byte("IPIPPRPDTIME")
)

// ProxyRequestFlags is the flags word of a ProxyRequest.
type ProxyRequestFlags uint32

const (
	// ProxyRequestFlagsHasAdTag marks a request that carries an adtag.
	ProxyRequestFlagsHasAdTag ProxyRequestFlags = 0x8
	// ProxyRequestFlagsEncrypted marks a request whose payload starts
	// with eight zero bytes (an encrypted MTProto payload).
	ProxyRequestFlagsEncrypted ProxyRequestFlags = 0x2
	// ProxyRequestFlagsMagic is always set by mtg.
	ProxyRequestFlagsMagic ProxyRequestFlags = 0x1000
	// ProxyRequestFlagsExtMode2 is always set by mtg.
	ProxyRequestFlagsExtMode2 ProxyRequestFlags = 0x20000
	// ProxyRequestFlagsIntermediate marks the intermediate transport.
	ProxyRequestFlagsIntermediate ProxyRequestFlags = 0x20000000
	// ProxyRequestFlagsAbridged marks the abridged transport.
	ProxyRequestFlagsAbridged ProxyRequestFlags = 0x40000000
	// ProxyRequestFlagsQuickAck marks a quick-ack packet.
	ProxyRequestFlagsQuickAck ProxyRequestFlags = 0x80000000
	// ProxyRequestFlagsPad marks the padded (secure) intermediate
	// transport. v2 always uses this one.
	ProxyRequestFlagsPad ProxyRequestFlags = 0x8000000
)

// ProxyRequestFlagsEncryptedPrefix is the eight-byte prefix that
// identifies an encrypted payload. It is all zeroes.
var ProxyRequestFlagsEncryptedPrefix [8]byte

func (f ProxyRequestFlags) Bytes() []byte {
	converted := make([]byte, 4)
	binary.LittleEndian.PutUint32(converted, uint32(f))

	return converted
}

// NonceRequest is the first RPC message sent to a middle proxy.
type NonceRequest struct {
	KeySelector []byte
	CryptoTS    []byte
	Nonce       []byte
}

// Bytes serializes the nonce request (32 bytes total).
func (r *NonceRequest) Bytes() []byte {
	buf := &bytes.Buffer{}

	buf.Write(TagNonce)
	buf.Write(r.KeySelector)
	buf.Write(NonceCryptoAES)
	buf.Write(r.CryptoTS)
	buf.Write(r.Nonce)

	return buf.Bytes()
}

// NewNonceRequest builds a nonce request from the middle-proxy secret
// (the raw body of https://core.telegram.org/getProxySecret). The
// key selector is the first four bytes of that secret and the crypto
// timestamp is the current unix time in seconds, which is why adtag
// mode needs an accurate clock (NTP).
func NewNonceRequest(proxySecret []byte) (*NonceRequest, error) {
	if len(proxySecret) < 4 {
		return nil, fmt.Errorf("proxy secret is too short: %d bytes", len(proxySecret))
	}

	nonce := make([]byte, 16)
	keySelector := make([]byte, 4)
	cryptoTS := make([]byte, 4)

	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("cannot generate nonce: %w", err)
	}

	copy(keySelector, proxySecret)
	timestamp := time.Now().Truncate(time.Second).Unix() % 4294967296
	binary.LittleEndian.PutUint32(cryptoTS, uint32(timestamp))

	return &NonceRequest{
		KeySelector: keySelector,
		CryptoTS:    cryptoTS,
		Nonce:       nonce,
	}, nil
}

// NonceResponse is the middle proxy's answer to a nonce request.
type NonceResponse struct {
	NonceRequest

	Type   []byte
	Crypto []byte
}

// Valid checks a nonce response against the request that produced it.
func (r *NonceResponse) Valid(req *NonceRequest) error {
	if !bytes.Equal(r.Type, TagNonce) {
		return fmt.Errorf("unexpected RPC type %x", r.Type)
	}

	if !bytes.Equal(r.Crypto, NonceCryptoAES) {
		return fmt.Errorf("unexpected crypto type %x", r.Crypto)
	}

	if !bytes.Equal(r.KeySelector, req.KeySelector) {
		return fmt.Errorf("unexpected key selector %x", r.KeySelector)
	}

	return nil
}

// NewNonceResponse parses a 32-byte nonce response.
func NewNonceResponse(data []byte) (*NonceResponse, error) {
	if len(data) != 32 {
		return nil, fmt.Errorf("unexpected nonce response length %d", len(data))
	}

	return &NonceResponse{
		NonceRequest: NonceRequest{
			KeySelector: data[4:8],
			CryptoTS:    data[12:16],
			Nonce:       data[16:],
		},
		Type:   data[:4],
		Crypto: data[8:12],
	}, nil
}

// HandshakeRequest is the second RPC message sent to a middle proxy.
var HandshakeRequest = append(TagHandshake,
	append(HandshakeFlags,
		append(HandshakeSenderPID, HandshakePeerPID...)...)...)

// HandshakeResponse is the middle proxy's answer to a handshake request.
type HandshakeResponse struct {
	Type      []byte
	Flags     []byte
	SenderPID []byte
	PeerPID   []byte
}

// Valid checks that a handshake response complements the request.
func (r *HandshakeResponse) Valid() error {
	if !bytes.Equal(r.Type, TagHandshake) {
		return fmt.Errorf("unexpected handshake tag %x", r.Type)
	}

	if !bytes.Equal(r.PeerPID, HandshakeSenderPID) {
		return fmt.Errorf("incorrect sender PID %x", r.PeerPID)
	}

	return nil
}

// NewHandshakeResponse parses a 32-byte handshake response.
func NewHandshakeResponse(data []byte) (*HandshakeResponse, error) {
	if len(data) != 32 {
		return nil, fmt.Errorf("incorrect handshake response length %d", len(data))
	}

	return &HandshakeResponse{
		Type:      data[:4],
		Flags:     data[4:8],
		SenderPID: data[8:20],
		PeerPID:   data[20:],
	}, nil
}

// ErrUnknownProxyResponseTag marks a ProxyResponse whose tag is
// not one of the known ones. The frame itself parsed fine, so the
// stream is still synchronized and the pump may skip the response
// and keep going (as v1's hub read loop did on parse errors).
var ErrUnknownProxyResponseTag = errors.New("unknown proxy response tag")

// ProxyResponseType classifies a ProxyResponse frame.
type ProxyResponseType uint8

const (
	ProxyResponseTypeAns ProxyResponseType = iota
	ProxyResponseTypeSimpleAck
	ProxyResponseTypeCloseExt
	ProxyResponseTypePing
)

// ProxyResponse is one reply from a middle proxy.
type ProxyResponse struct {
	Type    ProxyResponseType
	ConnID  [8]byte
	Payload []byte
	// PingID is set for ProxyResponseTypePing: the id the pong
	// must echo back.
	PingID uint64
}

// ParseProxyResponse parses a raw ProxyResponse packet (the payload
// of one MTProto frame received from a middle proxy).
func ParseProxyResponse(packet []byte) (*ProxyResponse, error) {
	var response ProxyResponse

	if len(packet) < 4 {
		return nil, fmt.Errorf("incorrect packet length: %d", len(packet))
	}

	tag := packet[:4]

	switch {
	case bytes.Equal(tag, TagProxyAns):
		if len(packet) < 16 {
			return nil, fmt.Errorf("incorrect proxy answer length: %d", len(packet))
		}

		response.Type = ProxyResponseTypeAns
		copy(response.ConnID[:], packet[8:16])
		response.Payload = packet[16:]

		return &response, nil
	case bytes.Equal(tag, TagSimpleAck):
		if len(packet) < 12 {
			return nil, fmt.Errorf("incorrect simple ack length: %d", len(packet))
		}

		response.Type = ProxyResponseTypeSimpleAck
		copy(response.ConnID[:], packet[4:12])
		response.Payload = packet[12:]

		return &response, nil
	case bytes.Equal(tag, TagCloseExt):
		// CloseExt always carries the ConnID (12 bytes total);
		// a bare tag is accepted leniently with a zero ConnID.
		if len(packet) != 4 && len(packet) < 12 {
			return nil, fmt.Errorf("incorrect close-ext length: %d", len(packet))
		}

		response.Type = ProxyResponseTypeCloseExt

		if len(packet) >= 12 {
			copy(response.ConnID[:], packet[4:12])
		}

		return &response, nil
	case bytes.Equal(tag, TagPing):
		if len(packet) < 12 {
			return nil, fmt.Errorf("incorrect ping length: %d", len(packet))
		}

		response.Type = ProxyResponseTypePing
		response.PingID = binary.LittleEndian.Uint64(packet[4:12])

		return &response, nil
	}

	return nil, fmt.Errorf("%w: %x", ErrUnknownProxyResponseTag, tag)
}

// BuildPong serializes a pong reply to a ping: the pong tag
// followed by the ping id as a little-endian uint64.
func BuildPong(pingID uint64) []byte {
	buf := &bytes.Buffer{}

	buf.Write(TagPong)

	if err := binary.Write(buf, binary.LittleEndian, pingID); err != nil {
		panic(err) // writing to a bytes.Buffer cannot fail
	}

	return buf.Bytes()
}

// BuildProxyRequest serializes one client packet as a ProxyRequest
// RPC message, exactly as mtg v1 did in wrappers/packetack/proxy.go:
//
//	[TagProxyRequest | flags | ConnID | clientIPPort | ourIPPort |
//	 ExtraSize | ProxyTag | len(adtag) | adtag | padding | packet]
//
// clientIPPort and ourIPPort are 20 bytes each: the 16-byte IPv6
// form of the address followed by the port as a little-endian
// uint32. The whole message is padded with zero bytes to a multiple
// of 4.
func BuildProxyRequest(flags ProxyRequestFlags, connID [8]byte, clientIPPort, ourIPPort, adTag, packet []byte) []byte {
	buf := &bytes.Buffer{}

	buf.Write(TagProxyRequest)
	buf.Write(flags.Bytes())
	buf.Write(connID[:])
	buf.Write(clientIPPort)
	buf.Write(ourIPPort)
	buf.Write(ProxyRequestExtraSize)
	buf.Write(ProxyRequestProxyTag)
	buf.WriteByte(byte(len(adTag)))
	buf.Write(adTag)
	buf.Write(make([]byte, (4-buf.Len()%4)%4))
	buf.Write(packet)

	return buf.Bytes()
}

// BaseProxyRequestFlags returns the flags every v2 adtag request
// carries: HAS_AD_TAG | MAGIC | EXT_MODE_2 | INTERMEDIATE | PAD,
// because v2 clients always speak padded intermediate.
func BaseProxyRequestFlags() ProxyRequestFlags {
	return ProxyRequestFlagsHasAdTag |
		ProxyRequestFlagsMagic |
		ProxyRequestFlagsExtMode2 |
		ProxyRequestFlagsIntermediate |
		ProxyRequestFlagsPad
}

// IPPort encodes an address as the 20-byte IP:port blob used in
// ProxyRequest: 16-byte IPv6 form of the IP + port as little-endian
// uint32. It mirrors v1's proxyGetIPPort.
func IPPort(ip []byte, port int) []byte {
	rv := make([]byte, 20)

	// ip is expected to be a 16-byte representation; shorter
	// representations are left-padded with zeroes by copy into the
	// tail of the first 16 bytes only if they are already 16 bytes.
	// Callers pass net.IP.To16().
	copy(rv[:16], ip)
	binary.LittleEndian.PutUint32(rv[16:], uint32(port))

	return rv
}
