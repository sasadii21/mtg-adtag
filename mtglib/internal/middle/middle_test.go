package middle

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/9seconds/mtg/v2/essentials"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

type MiddleTestSuite struct {
	suite.Suite
}

func (s *MiddleTestSuite) TestBuildProxyRequestLayout() {
	connID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	clientIPPort := IPPort(net.ParseIP("203.0.113.10").To16(), 12345)
	ourIPPort := IPPort(net.ParseIP("198.51.100.20").To16(), 443)
	adTag := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	packet := []byte{0x10, 0x20, 0x30, 0x40}

	req := BuildProxyRequest(BaseProxyRequestFlags(), connID, clientIPPort, ourIPPort, adTag, packet)

	// Layout: tag(4) flags(4) connID(8) client(20) our(20)
	// extraSize(4) proxyTag(4) adtagLen(1) adtag(4) pad(?) packet(4).
	s.Equal(TagProxyRequest, req[:4])
	s.Equal(uint32(0x28021008), binary.LittleEndian.Uint32(req[4:8]))
	s.Equal(connID[:], req[8:16])
	s.Equal(clientIPPort, req[16:36])
	s.Equal(ourIPPort, req[36:56])
	s.Equal(ProxyRequestExtraSize, req[56:60])
	s.Equal(ProxyRequestProxyTag, req[60:64])
	s.Equal(byte(len(adTag)), req[64])
	s.Equal(adTag, req[65:69])
	// 69 bytes so far; padded to a multiple of 4 (72), then packet.
	s.Equal(packet, req[72:76])
	s.Len(req, 76)
}

func (s *MiddleTestSuite) TestBuildProxyRequestEncryptedFlag() {
	packet := make([]byte, 16) // starts with eight zero bytes
	flags := BaseProxyRequestFlags()

	if bytes.HasPrefix(packet, ProxyRequestFlagsEncryptedPrefix[:]) {
		flags |= ProxyRequestFlagsEncrypted
	}

	s.Equal(ProxyRequestFlagsEncrypted, flags&ProxyRequestFlagsEncrypted)
}

func (s *MiddleTestSuite) TestParseProxyResponse() {
	// ProxyAns: tag + 4 bytes + connID(8) + payload.
	packet := append([]byte{}, TagProxyAns...)
	packet = append(packet, []byte{0, 0, 0, 0}...)
	packet = append(packet, []byte{1, 2, 3, 4, 5, 6, 7, 8}...)
	packet = append(packet, []byte{0xde, 0xad}...)

	resp, err := ParseProxyResponse(packet)
	s.NoError(err)
	s.Equal(ProxyResponseTypeAns, resp.Type)
	s.Equal([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, resp.ConnID)
	s.Equal([]byte{0xde, 0xad}, resp.Payload)

	// SimpleAck: tag + connID(8) + payload.
	packet = append([]byte{}, TagSimpleAck...)
	packet = append(packet, []byte{9, 9, 9, 9, 9, 9, 9, 9}...)
	packet = append(packet, []byte{0xbe, 0xef}...)

	resp, err = ParseProxyResponse(packet)
	s.NoError(err)
	s.Equal(ProxyResponseTypeSimpleAck, resp.Type)
	s.Equal([]byte{0xbe, 0xef}, resp.Payload)

	// CloseExt: tag + connID(8).
	packet = append([]byte{}, TagCloseExt...)
	packet = append(packet, []byte{1, 2, 3, 4, 5, 6, 7, 8}...)

	resp, err = ParseProxyResponse(packet)
	s.NoError(err)
	s.Equal(ProxyResponseTypeCloseExt, resp.Type)
	s.Equal([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, resp.ConnID)

	// A bare CloseExt tag is accepted leniently, with a zero ConnID.
	resp, err = ParseProxyResponse(TagCloseExt)
	s.NoError(err)
	s.Equal(ProxyResponseTypeCloseExt, resp.Type)

	// Ping: tag + ping id(8).
	packet = append([]byte{}, TagPing...)
	packet = append(packet, []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11}...)

	resp, err = ParseProxyResponse(packet)
	s.NoError(err)
	s.Equal(ProxyResponseTypePing, resp.Type)
	s.Equal(uint64(0x1122334455667788), resp.PingID)

	// A pong echoes the ping id back.
	s.Equal([]byte{0xa7, 0xea, 0x30, 0x84, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11},
		BuildPong(resp.PingID))

	// Unknown tag.
	_, err = ParseProxyResponse([]byte{0x00, 0x00, 0x00, 0x00})
	s.ErrorIs(err, ErrUnknownProxyResponseTag)

	// Too short.
	_, err = ParseProxyResponse([]byte{0x01, 0x02})
	s.Error(err)
}

func (s *MiddleTestSuite) TestFrameRoundTrip() {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		frame := NewMTProtoFrame(essentials.WrapNetConn(server), 0)

		for i := 0; i < 3; i++ {
			data, err := frame.Read()
			if err != nil {
				return
			}

			_ = frame.Write(data)
		}
	}()

	frame := NewMTProtoFrame(essentials.WrapNetConn(client), 0)

	for _, msg := range [][]byte{
		// MTProto frame payloads must be a multiple of 4 bytes
		// (the frame layer rejects other lengths, as in v1);
		// all real payloads — nonce, handshake, ProxyRequest —
		// satisfy this.
		[]byte("hello middle proxy!!"),
		bytes.Repeat([]byte{0x42}, 100),
		[]byte{0x00, 0x00, 0x00, 0x00},
	} {
		s.NoError(frame.Write(msg))

		got, err := frame.Read()
		s.NoError(err)
		s.Equal(msg, got)
	}
}

func (s *MiddleTestSuite) TestFrameRejectsWrongSeqNo() {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	done := make(chan error, 1)

	go func() {
		frame := NewMTProtoFrame(essentials.WrapNetConn(server), 5)
		_, err := frame.Read()
		done <- err
	}()

	frame := NewMTProtoFrame(essentials.WrapNetConn(client), 0)
	s.NoError(frame.Write([]byte("test")))

	s.Error(<-done)
}

func (s *MiddleTestSuite) TestNonceRequest() {
	secret := bytes.Repeat([]byte{0x11}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)
	s.Len(req.Bytes(), 32)
	s.Equal(TagNonce, req.Bytes()[:4])
	s.Equal(secret[:4], req.KeySelector)
	s.Equal(NonceCryptoAES, req.Bytes()[8:12])

	_, err = NewNonceRequest([]byte{0x01})
	s.Error(err)
}

func (s *MiddleTestSuite) TestNonceResponseRoundTrip() {
	secret := bytes.Repeat([]byte{0x22}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)

	// Build a plausible response: tag + key selector + AES crypto
	// + crypto TS + nonce.
	respBytes := &bytes.Buffer{}
	respBytes.Write(TagNonce)
	respBytes.Write(req.KeySelector)
	respBytes.Write(NonceCryptoAES)
	respBytes.Write(req.CryptoTS)
	respBytes.Write(req.Nonce)

	resp, err := NewNonceResponse(respBytes.Bytes())
	s.NoError(err)
	s.NoError(resp.Valid(req))

	// Validation only covers the type, the crypto and the key
	// selector (as in v1); a response built for a different secret
	// — hence a different key selector — must fail.
	otherSecret := bytes.Repeat([]byte{0x99}, 128)
	other, err := NewNonceRequest(otherSecret)
	s.NoError(err)
	s.Error(resp.Valid(other))
}

func (s *MiddleTestSuite) TestHandshakeResponse() {
	respBytes := &bytes.Buffer{}
	respBytes.Write(TagHandshake)
	respBytes.Write(HandshakeFlags)
	respBytes.Write([]byte("SERVER123456"))
	respBytes.Write(HandshakeSenderPID)

	resp, err := NewHandshakeResponse(respBytes.Bytes())
	s.NoError(err)
	s.NoError(resp.Valid())

	_, err = NewHandshakeResponse([]byte{1, 2, 3})
	s.Error(err)
}

func (s *MiddleTestSuite) TestCipherRoundTrip() {
	secret := bytes.Repeat([]byte{0x33}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)

	respBytes := &bytes.Buffer{}
	respBytes.Write(TagNonce)
	respBytes.Write(req.KeySelector)
	respBytes.Write(NonceCryptoAES)
	respBytes.Write(req.CryptoTS)
	respBytes.Write(req.Nonce)

	resp, err := NewNonceResponse(respBytes.Bytes())
	s.NoError(err)

	local := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 12345}
	remote := &net.TCPAddr{IP: net.ParseIP("149.154.175.50"), Port: 8888}

	encKey, encIV := deriveKeys("CLIENT", req, resp, local, remote, secret)
	decKey, decIV := deriveKeys("SERVER", req, resp, local, remote, secret)

	// Keys for the two directions must differ.
	s.NotEqual(encKey, decKey)

	// And deriving the same direction twice must be deterministic.
	encKey2, encIV2 := deriveKeys("CLIENT", req, resp, local, remote, secret)
	s.Equal(encKey, encKey2)
	s.Equal(encIV, encIV2)

	plain := bytes.Repeat([]byte{0x5a}, 64)

	encBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	encrypted := make([]byte, len(plain))
	cipher.NewCBCEncrypter(encBlock, encIV).CryptBlocks(encrypted, plain)

	decBlock, err := aes.NewCipher(decKey)
	s.NoError(err)

	// Decrypting with the SERVER keys must NOT recover the
	// CLIENT-encrypted data (different keys); decrypting with the
	// CLIENT keys must.
	decrypted := make([]byte, len(plain))
	cipher.NewCBCDecrypter(decBlock, decIV).CryptBlocks(decrypted, encrypted)
	s.NotEqual(plain, decrypted)

	encBlock2, err := aes.NewCipher(encKey)
	s.NoError(err)

	decrypted2 := make([]byte, len(plain))
	cipher.NewCBCDecrypter(encBlock2, encIV).CryptBlocks(decrypted2, encrypted)
	s.Equal(plain, decrypted2)
}

func (s *MiddleTestSuite) TestBlockCipherConnOverPipe() {
	secret := bytes.Repeat([]byte{0x44}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)

	respBytes := &bytes.Buffer{}
	respBytes.Write(TagNonce)
	respBytes.Write(req.KeySelector)
	respBytes.Write(NonceCryptoAES)
	respBytes.Write(req.CryptoTS)
	respBytes.Write(req.Nonce)

	resp, err := NewNonceResponse(respBytes.Bytes())
	s.NoError(err)

	local := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 12345}
	remote := &net.TCPAddr{IP: net.ParseIP("149.154.175.50"), Port: 8888}

	// One side encrypts with CLIENT keys, the other decrypts with
	// CLIENT keys (as the middle proxy would in reverse).
	encKey, encIV := deriveKeys("CLIENT", req, resp, local, remote, secret)

	encBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	decBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	writer := newBlockCipherConn(essentials.WrapNetConn(a),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))
	reader := newBlockCipherConn(essentials.WrapNetConn(b),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))

	go func() {
		_, _ = writer.Write(bytes.Repeat([]byte{0xab}, 32))
		_, _ = writer.Write(bytes.Repeat([]byte{0xcd}, 16))
	}()

	got := make([]byte, 48)
	_, err = readFull(reader, got)
	s.NoError(err)
	s.Equal(bytes.Repeat([]byte{0xab}, 32), got[:32])
	s.Equal(bytes.Repeat([]byte{0xcd}, 16), got[32:])
}

func readFull(r *blockCipherConn, buf []byte) (int, error) {
	total := 0

	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n

		if err != nil {
			return total, err
		}
	}

	return total, nil
}

func (s *MiddleTestSuite) TestBlockCipherConnPadsWrites() {
	// A write whose length is not a multiple of 16 must be padded
	// to a whole number of AES blocks with the MTProto padding
	// word, encrypted along with the data: the reader gets the
	// payload followed by the pad bytes.
	secret := bytes.Repeat([]byte{0x77}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)

	respBytes := &bytes.Buffer{}
	respBytes.Write(TagNonce)
	respBytes.Write(req.KeySelector)
	respBytes.Write(NonceCryptoAES)
	respBytes.Write(req.CryptoTS)
	respBytes.Write(req.Nonce)

	resp, err := NewNonceResponse(respBytes.Bytes())
	s.NoError(err)

	local := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 12345}
	remote := &net.TCPAddr{IP: net.ParseIP("149.154.175.50"), Port: 8888}

	encKey, encIV := deriveKeys("CLIENT", req, resp, local, remote, secret)

	encBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	decBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	writer := newBlockCipherConn(essentials.WrapNetConn(a),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))
	reader := newBlockCipherConn(essentials.WrapNetConn(b),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))

	payload := bytes.Repeat([]byte{0xab}, 44) // 44 bytes, like a nonce frame

	go func() {
		n, err := writer.Write(payload)
		s.NoError(err)
		s.Equal(len(payload), n)
	}()

	got := make([]byte, 48)
	_, err = readFull(reader, got)
	s.NoError(err)
	s.Equal(payload, got[:44])
	s.Equal([]byte{0x04, 0x00, 0x00, 0x00}, got[44:])
}

func (s *MiddleTestSuite) TestFrameOverCipherRoundTrip() {
	// MTProto frames over the cipher: the frame writer sends no
	// padding, the cipher pads to a block, and the reader skips
	// the trailing pad bytes of the previous frame.
	secret := bytes.Repeat([]byte{0x88}, 128)

	req, err := NewNonceRequest(secret)
	s.NoError(err)

	respBytes := &bytes.Buffer{}
	respBytes.Write(TagNonce)
	respBytes.Write(req.KeySelector)
	respBytes.Write(NonceCryptoAES)
	respBytes.Write(req.CryptoTS)
	respBytes.Write(req.Nonce)

	resp, err := NewNonceResponse(respBytes.Bytes())
	s.NoError(err)

	local := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 12345}
	remote := &net.TCPAddr{IP: net.ParseIP("149.154.175.50"), Port: 8888}

	encKey, encIV := deriveKeys("CLIENT", req, resp, local, remote, secret)

	encBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	decBlock, err := aes.NewCipher(encKey)
	s.NoError(err)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	writer := newBlockCipherConn(essentials.WrapNetConn(a),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))
	reader := newBlockCipherConn(essentials.WrapNetConn(b),
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, encIV))

	go func() {
		frame := NewMTProtoFrame(writer, 0)

		for i := 0; i < 3; i++ {
			data, err := frame.Read()
			if err != nil {
				return
			}

			_ = frame.Write(data)
		}
	}()

	frame := NewMTProtoFrame(reader, 0)

	for _, msg := range [][]byte{
		bytes.Repeat([]byte{0x42}, 32),
		bytes.Repeat([]byte{0x43}, 44),
		bytes.Repeat([]byte{0x44}, 100),
	} {
		s.NoError(frame.Write(msg))

		got, err := frame.Read()
		s.NoError(err)
		s.Equal(msg, got)
	}
}

func (s *MiddleTestSuite) TestParseProxyConfig() {
	data := `# force_probability 10 10
default 2;
proxy_for 1 149.154.175.50:8888;
proxy_for -1 149.154.175.50:8888;
proxy_for 2 149.154.161.144:8888;
proxy_for 203 91.105.192.110:443;
garbage line
proxy_for 100 not-an-address;
`

	parsed := ParseProxyConfig(data)
	s.Equal([]string{"149.154.175.50:8888"}, parsed[1])
	s.Equal([]string{"149.154.175.50:8888"}, parsed[-1])
	s.Equal([]string{"149.154.161.144:8888"}, parsed[2])
	s.Equal([]string{"91.105.192.110:443"}, parsed[203])
	s.Equal([]string{"not-an-address"}, parsed[100])
}

func (s *MiddleTestSuite) TestDiscoveryGetAddressesFallback() {
	d := NewDiscovery(nil, nil)
	d.SetForTest(bytes.Repeat([]byte{0x55}, 128), map[int][]string{
		2: {"149.154.161.144:8888"},
	})

	// DC 1 is missing, so it falls back to the default DC 2.
	s.Equal([]string{"149.154.161.144:8888"}, d.GetAddresses(1))
	// A negative DC falls back to its absolute value / default.
	s.Equal([]string{"149.154.161.144:8888"}, d.GetAddresses(-2))
	s.Equal([]string{"149.154.161.144:8888"}, d.GetAddresses(2))
	s.NotEmpty(d.Secret())
}

func (s *MiddleTestSuite) TestClientPacketRoundTrip() {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_ = WriteClientPacket(server, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, false)
		_ = WriteClientPacket(server, []byte{0xaa, 0xbb, 0xcc, 0xdd}, true)
	}()

	packet, quick, err := ReadClientPacket(client)
	s.NoError(err)
	s.False(quick)
	s.Equal([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, packet)

	// A simple-acked packet is written raw, without a length
	// prefix; read it back as raw bytes to prove that.
	raw := make([]byte, 4)

	_, err = io.ReadFull(client, raw)
	s.NoError(err)
	s.Equal([]byte{0xaa, 0xbb, 0xcc, 0xdd}, raw)
}

func TestMiddle(t *testing.T) {
	t.Parallel()
	suite.Run(t, &MiddleTestSuite{})
}

var _ = require.NoError

// fakeMiddleServer is a minimal in-test Telegram middle proxy: it
// performs the nonce + handshake exchanges and then echoes every
// ProxyRequest payload back as a ProxyAns. It exists to test Dial
// and Pump end to end without a real Telegram server or adtag. It
// accepts any number of connections, so the pool tests can count
// how many TCP connections N streams needed.
type fakeMiddleServer struct {
	t      *testing.T
	secret []byte
	ln     net.Listener
	addr   string

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	accepted atomic.Int32
}

func newFakeMiddleServer(t *testing.T, secret []byte) *fakeMiddleServer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := &fakeMiddleServer{t: t, secret: secret, ln: ln, addr: ln.Addr().String(), conns: map[net.Conn]struct{}{}}

	go s.serve()

	return s
}

// acceptedCount returns how many TCP connections the server has
// accepted so far.
func (s *fakeMiddleServer) acceptedCount() int {
	return int(s.accepted.Load())
}

// closeConns closes every accepted connection, as if Telegram had
// dropped them all at once.
func (s *fakeMiddleServer) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for conn := range s.conns {
		conn.Close() //nolint: errcheck
	}
}

func (s *fakeMiddleServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}

		s.accepted.Add(1)

		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		go s.handleConn(conn)
	}
}

func (s *fakeMiddleServer) handleConn(conn net.Conn) {
	defer func() {
		conn.Close() //nolint: errcheck

		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()

	raw := essentials.WrapNetConn(conn)

	// Nonce exchange over plain frames, sequence -2.
	nonceFrame := NewMTProtoFrame(raw, SeqNoNonce)

	nonceData, err := nonceFrame.Read()
	if err != nil {
		return
	}

	req := &NonceRequest{
		KeySelector: nonceData[4:8],
		CryptoTS:    nonceData[12:16],
		Nonce:       nonceData[16:32],
	}

	resp := &NonceResponse{
		NonceRequest: NonceRequest{
			KeySelector: req.KeySelector,
			CryptoTS:    req.CryptoTS,
			Nonce:       req.Nonce,
		},
		Type:   TagNonce,
		Crypto: NonceCryptoAES,
	}

	if err := nonceFrame.Write(resp.Bytes()); err != nil {
		return
	}

	// From here the stream is ciphered. The server derives its
	// keys with "client" = the dialer (its remote) and "remote" =
	// itself (its local), which reproduces the keys the dialer
	// derived with client = itself, remote = the server.
	remoteAddr := conn.RemoteAddr().(*net.TCPAddr)
	localAddr := conn.LocalAddr().(*net.TCPAddr)

	encKey, encIV := deriveKeys("SERVER", req, resp, remoteAddr, localAddr, s.secret)
	decKey, decIV := deriveKeys("CLIENT", req, resp, remoteAddr, localAddr, s.secret)

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return
	}

	decBlock, err := aes.NewCipher(decKey)
	if err != nil {
		return
	}

	ciphered := newBlockCipherConn(raw,
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, decIV))

	// Handshake exchange over ciphered frames, sequence -1.
	frame := NewMTProtoFrame(ciphered, SeqNoHandshake)

	handshakeData, err := frame.Read()
	if err != nil {
		return
	}

	if !bytes.Equal(handshakeData, HandshakeRequest) {
		return
	}

	hsResp := &bytes.Buffer{}
	hsResp.Write(TagHandshake)
	hsResp.Write(HandshakeFlags)
	hsResp.Write([]byte("SERVER123456"))
	hsResp.Write(HandshakeSenderPID)

	if err := frame.Write(hsResp.Bytes()); err != nil {
		return
	}

	// Echo ProxyRequests as ProxyAns frames.
	for {
		data, err := frame.Read()
		if err != nil {
			return
		}

		if len(data) < 65 {
			return
		}

		adTagLen := int(data[64])
		padLen := (4 - (65+adTagLen)%4) % 4
		packet := data[65+adTagLen+padLen:]

		ans := &bytes.Buffer{}
		ans.Write(TagProxyAns)
		ans.Write([]byte{0, 0, 0, 0})
		ans.Write(data[8:16]) // ConnID
		ans.Write(packet)

		if err := frame.Write(ans.Bytes()); err != nil {
			return
		}
	}
}

// testDialer dials plain TCP and wraps the result as an
// essentials.Conn.
type testDialer struct{}

func (testDialer) Dial(network, address string) (essentials.Conn, error) {
	conn, err := net.Dial(network, address)
	if err != nil {
		return nil, err
	}

	return essentials.WrapNetConn(conn), nil
}

func (s *MiddleTestSuite) TestPumpAgainstFakeMiddleProxy() {
	secret := bytes.Repeat([]byte{0x66}, 128)
	adTag := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	server := newFakeMiddleServer(s.T(), secret)
	defer server.ln.Close()

	discovery := NewDiscovery(nil, nil)
	discovery.SetForTest(secret, map[int][]string{2: {server.addr}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	middleConn, err := Dial(ctx, testDialer{}, discovery, DialOptions{
		DC:           2,
		ConnID:       NewConnID(),
		ClientIPPort: IPPort(net.ParseIP("203.0.113.10").To16(), 12345),
		OurIPPort:    IPPort(net.ParseIP("198.51.100.20").To16(), 443),
		AdTag:        adTag,
	})
	if !s.NoError(err) {
		return
	}

	defer middleConn.Close()

	// The "client" side of the pump is a pipe carrying
	// padded-intermediate packets, as the decrypted obfuscated2
	// stream would.
	clientSide, proxySide := net.Pipe()
	defer clientSide.Close()
	defer proxySide.Close()

	pumpErr := make(chan error, 1)

	go func() {
		pumpErr <- Pump(ctx, essentials.WrapNetConn(proxySide), middleConn, noopLogger{})
	}()

	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}
	s.NoError(WriteClientPacket(clientSide, payload, false))

	got, _, err := ReadClientPacket(clientSide)
	s.NoError(err)
	s.Equal(payload, got)

	// Shut the pump down and make sure it exits promptly.
	clientSide.Close()

	select {
	case err := <-pumpErr:
		s.Error(err) // the pump ends with an error once a side closes
	case <-time.After(5 * time.Second):
		s.Fail("pump did not exit after the client closed")
	}
}

func (s *MiddleTestSuite) TestPoolMultiplexesStreams() {
	secret := bytes.Repeat([]byte{0x66}, 128)
	adTag := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	server := newFakeMiddleServer(s.T(), secret)
	defer server.ln.Close()

	discovery := NewDiscovery(nil, nil)
	discovery.SetForTest(secret, map[int][]string{2: {server.addr}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := NewPool(testDialer{}, discovery, noopLogger{}, 2)
	defer pool.Close()

	opts := DialOptions{
		DC:           2,
		ClientIPPort: IPPort(net.ParseIP("203.0.113.10").To16(), 12345),
		OurIPPort:    IPPort(net.ParseIP("198.51.100.20").To16(), 443),
		AdTag:        adTag,
	}

	stream1, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	stream2, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	// Both streams share one TCP connection to the fake server.
	s.Equal(1, server.acceptedCount())

	// Distinct payloads route back to the right stream by ConnID.
	payload1 := []byte{0x01, 0x02, 0x03, 0x04}
	payload2 := []byte{0x05, 0x06, 0x07, 0x08}

	s.NoError(stream1.WritePacket(payload1, false))
	s.NoError(stream2.WritePacket(payload2, false))

	resp1, err := stream1.ReadResponse()
	if !s.NoError(err) {
		return
	}

	s.Equal(payload1, resp1.Payload)

	resp2, err := stream2.ReadResponse()
	if !s.NoError(err) {
		return
	}

	s.Equal(payload2, resp2.Payload)

	// A third stream needs a second TCP connection (max 2 per conn).
	stream3, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	defer stream3.Close()

	s.Equal(2, server.acceptedCount())

	// Closing one stream leaves the others working on the same
	// shared connection.
	s.NoError(stream1.Close())
	s.NoError(stream2.WritePacket(payload2, false))

	resp2, err = stream2.ReadResponse()
	if !s.NoError(err) {
		return
	}

	s.Equal(payload2, resp2.Payload)

	s.NoError(stream2.Close())
}

func (s *MiddleTestSuite) TestPoolSharedConnFailure() {
	secret := bytes.Repeat([]byte{0x66}, 128)
	adTag := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	server := newFakeMiddleServer(s.T(), secret)
	defer server.ln.Close()

	discovery := NewDiscovery(nil, nil)
	discovery.SetForTest(secret, map[int][]string{2: {server.addr}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := NewPool(testDialer{}, discovery, noopLogger{}, DefaultMaxStreamsPerConnection)
	defer pool.Close()

	opts := DialOptions{
		DC:           2,
		ClientIPPort: IPPort(net.ParseIP("203.0.113.10").To16(), 12345),
		OurIPPort:    IPPort(net.ParseIP("198.51.100.20").To16(), 443),
		AdTag:        adTag,
	}

	stream1, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	stream2, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	s.Equal(1, server.acceptedCount())

	// Telegram drops the shared connection: every stream on it
	// fails promptly instead of hanging.
	server.closeConns()

	_, err = stream1.ReadResponse()
	s.ErrorIs(err, ErrStreamClosed)

	_, err = stream2.ReadResponse()
	s.ErrorIs(err, ErrStreamClosed)

	// The next client gets a fresh connection.
	stream3, err := pool.Get(ctx, opts)
	if !s.NoError(err) {
		return
	}

	defer stream3.Close()

	s.Equal(2, server.acceptedCount())
}

func (s *MiddleTestSuite) TestPumpOverMultiplexedStream() {
	secret := bytes.Repeat([]byte{0x66}, 128)
	adTag := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	server := newFakeMiddleServer(s.T(), secret)
	defer server.ln.Close()

	discovery := NewDiscovery(nil, nil)
	discovery.SetForTest(secret, map[int][]string{2: {server.addr}})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool := NewPool(testDialer{}, discovery, noopLogger{}, DefaultMaxStreamsPerConnection)
	defer pool.Close()

	stream, err := pool.Get(ctx, DialOptions{
		DC:           2,
		ClientIPPort: IPPort(net.ParseIP("203.0.113.10").To16(), 12345),
		OurIPPort:    IPPort(net.ParseIP("198.51.100.20").To16(), 443),
		AdTag:        adTag,
	})
	if !s.NoError(err) {
		return
	}

	clientSide, proxySide := net.Pipe()
	defer clientSide.Close()
	defer proxySide.Close()

	pumpErr := make(chan error, 1)

	go func() {
		pumpErr <- Pump(ctx, essentials.WrapNetConn(proxySide), stream, noopLogger{})
	}()

	payload := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}
	s.NoError(WriteClientPacket(clientSide, payload, false))

	got, _, err := ReadClientPacket(clientSide)
	s.NoError(err)
	s.Equal(payload, got)

	// Shut the pump down and make sure it exits promptly; closing
	// the stream only detaches it, the shared connection survives.
	clientSide.Close()

	select {
	case err := <-pumpErr:
		s.Error(err) // the pump ends with an error once a side closes
	case <-time.After(5 * time.Second):
		s.Fail("pump did not exit after the client closed")
	}
}
