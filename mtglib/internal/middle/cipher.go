package middle

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/9seconds/mtg/v2/essentials"
)

// deriveKeys derives the AES-256 key and AES IV for one direction of
// the middle-proxy cipher, ported verbatim from mtg v1
// (wrappers/stream/mtproto_cipher.go, mtprotoDeriveKeys).
//
// The message hashed is:
//
//	resp.Nonce | req.Nonce | req.CryptoTS | serverIPv4 |
//	clientPort | "CLIENT"|"SERVER" | clientIPv4 | remotePort |
//	secret | resp.Nonce | [clientIPv6 | remoteIPv6] | req.Nonce
//
// IPv4 addresses are written reversed; for IPv6 the IPv4 slots hold
// four zero bytes and the full 16-byte addresses are appended after
// the second resp.Nonce.
//
//	key = md5(data[1:])[:12] || sha1(data)
//	iv  = md5(data[2:])
func deriveKeys(purpose string, req *NonceRequest, resp *NonceResponse, client, remote *net.TCPAddr, secret []byte) ([]byte, []byte) {
	message := &bytes.Buffer{}

	message.Write(resp.Nonce)
	message.Write(req.Nonce)
	message.Write(req.CryptoTS)

	clientIPv4 := []byte{0x00, 0x00, 0x00, 0x00}
	serverIPv4 := []byte{0x00, 0x00, 0x00, 0x00}

	if client.IP.To4() != nil {
		clientIPv4 = reverseBytes(client.IP.To4())
		serverIPv4 = reverseBytes(remote.IP.To4())
	}

	message.Write(serverIPv4)

	var port [2]byte

	binary.LittleEndian.PutUint16(port[:], uint16(client.Port))
	message.Write(port[:])
	message.WriteString(purpose)
	message.Write(clientIPv4)
	binary.LittleEndian.PutUint16(port[:], uint16(remote.Port))
	message.Write(port[:])
	message.Write(secret)
	message.Write(resp.Nonce)

	if client.IP.To4() == nil {
		message.Write(client.IP.To16())
		message.Write(remote.IP.To16())
	}

	message.Write(req.Nonce)

	data := message.Bytes()
	md5sum := md5.Sum(data[1:])
	sha1sum := sha1.Sum(data)

	key := append(md5sum[:12], sha1sum[:]...)
	iv := md5.Sum(data[2:])

	return key, iv[:]
}

func reverseBytes(data []byte) []byte {
	rv := make([]byte, len(data))

	for i, v := range data {
		rv[len(data)-1-i] = v
	}

	return rv
}

// blockCipherConn is a byte stream encrypted with AES-CBC, ported
// from mtg v1 (wrappers/stream/blockcipher.go). Writes are padded
// to a multiple of the 16-byte AES block size with the MTProto
// padding word (0x04 0x00 0x00 0x00) and the pad bytes are encrypted
// along with the frame — this is where the 16-byte alignment of
// MTProto frames happens (see mtprotoFrame). The frame layer itself
// writes no padding, because the plaintext nonce frame must not be
// padded: stray plaintext pad bytes would corrupt the first cipher
// block when the stream switches to CBC. Reads decrypt whole
// 16-byte blocks; TCP segmentation is hidden by buffering encrypted
// bytes until a whole block is available. The read and write
// directions use independent ciphers and locks, so one reader and
// one writer goroutine may use the connection concurrently.
type blockCipherConn struct {
	essentials.Conn

	enc cipher.BlockMode
	dec cipher.BlockMode

	readMu  sync.Mutex
	decBuf  []byte
	rawBuf  []byte
	writeMu sync.Mutex
}

func newBlockCipherConn(parent essentials.Conn, enc, dec cipher.BlockMode) *blockCipherConn {
	return &blockCipherConn{
		Conn: parent,
		enc:  enc,
		dec:  dec,
	}
}

func (c *blockCipherConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.decBuf) == 0 {
		if err := c.fillDecrypted(); err != nil {
			return 0, err
		}
	}

	n := copy(p, c.decBuf)
	c.decBuf = c.decBuf[n:]

	return n, nil
}

func (c *blockCipherConn) fillDecrypted() error {
	tmp := make([]byte, 8192)

	for len(c.rawBuf) < aes.BlockSize {
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			c.rawBuf = append(c.rawBuf, tmp[:n]...)
		}

		if err != nil {
			return err
		}
	}

	blocks := len(c.rawBuf) / aes.BlockSize * aes.BlockSize
	plain := make([]byte, blocks)
	c.dec.CryptBlocks(plain, c.rawBuf[:blocks])
	c.rawBuf = append([]byte(nil), c.rawBuf[blocks:]...)
	c.decBuf = append(c.decBuf, plain...)

	return nil
}

func (c *blockCipherConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// Pad the frame to a whole number of AES blocks with the
	// MTProto padding word. The pad bytes are encrypted along with
	// the frame; the peer's frame reader skips them as leading
	// padding words on the next frame.
	paddingLength := (aes.BlockSize - len(p)%aes.BlockSize) % aes.BlockSize

	padded := make([]byte, len(p)+paddingLength)
	copy(padded, p)
	copy(padded[len(p):], bytes.Repeat(mtprotoFramePadding, paddingLength/4))

	encrypted := make([]byte, len(padded))
	c.enc.CryptBlocks(encrypted, padded)

	n, err := c.Conn.Write(encrypted)
	if err != nil {
		return n, err
	}

	// The caller wrote len(p) plaintext bytes; report that, as the
	// v1 block cipher did (it returned the parent's Write result for
	// the encrypted buffer of the same length).
	_ = n

	return len(p), nil
}

// newMiddleProxyCipher builds the ciphered stream used after the
// nonce exchange, mirroring v1's NewMiddleProxyCipher: the client
// direction uses the CLIENT-derived keys for encryption and the
// SERVER-derived keys for decryption.
func newMiddleProxyCipher(parent essentials.Conn, req *NonceRequest, resp *NonceResponse, secret []byte) (essentials.Conn, error) {
	localAddr, ok := parent.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("local address is not a TCP address: %v", parent.LocalAddr())
	}

	remoteAddr, ok := parent.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("remote address is not a TCP address: %v", parent.RemoteAddr())
	}

	encKey, encIV := deriveKeys("CLIENT", req, resp, localAddr, remoteAddr, secret)
	decKey, decIV := deriveKeys("SERVER", req, resp, localAddr, remoteAddr, secret)

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fmt.Errorf("cannot create encryption cipher: %w", err)
	}

	decBlock, err := aes.NewCipher(decKey)
	if err != nil {
		return nil, fmt.Errorf("cannot create decryption cipher: %w", err)
	}

	return newBlockCipherConn(
		parent,
		cipher.NewCBCEncrypter(encBlock, encIV),
		cipher.NewCBCDecrypter(decBlock, decIV),
	), nil
}

// Ensure blockCipherConn satisfies the essentials.Conn interface.
var _ essentials.Conn = (*blockCipherConn)(nil)

// Ensure io.ReadWriter compatibility for the frame layer.
var _ io.ReadWriter = (*blockCipherConn)(nil)
