package middle

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/9seconds/mtg/v2/essentials"
)

const clientPacketMaxLength = 16777216

// ReadClientPacket reads one padded-intermediate packet from the
// client (the decrypted obfuscated2 stream in v2). The format is
// the one mtg v1 used for ConnectionTypeSecure:
//
//	[len:uint32 LE][payload + padding]
//
// The length includes the padding bytes; the payload itself is
// truncated to a multiple of 4 bytes on read. A length with the
// high bit set marks a quick-ack packet (the bit is stripped).
func ReadClientPacket(r io.Reader) (packet []byte, quick bool, err error) {
	var lenBuf [4]byte

	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, false, fmt.Errorf("cannot read packet length: %w", err)
	}

	length := binary.LittleEndian.Uint32(lenBuf[:])

	if length > 0x80000000 {
		quick = true
		length -= 0x80000000
	}

	if length == 0 || length > clientPacketMaxLength {
		return nil, false, fmt.Errorf("incorrect packet length %d", length)
	}

	buf := make([]byte, length)

	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, false, fmt.Errorf("cannot read packet: %w", err)
	}

	// Padded intermediate payloads are truncated to a multiple of 4.
	length -= length % 4

	return buf[:length], quick, nil
}

// WriteClientPacket writes one padded-intermediate packet to the
// client. If simple is true, the payload is written raw, without a
// length prefix — that is how a SimpleAck reply is delivered (see
// mtg v1 wrappers/packetack/client_intermediate_secure.go).
// Otherwise a length prefix is written and 0-3 random padding bytes
// are appended, as in v1.
func WriteClientPacket(w io.Writer, packet []byte, simple bool) error {
	if simple {
		if _, err := w.Write(packet); err != nil {
			return fmt.Errorf("cannot send simple-acked packet: %w", err)
		}

		return nil
	}

	var pad [1]byte

	if _, err := rand.Read(pad[:]); err != nil {
		return fmt.Errorf("cannot generate padding: %w", err)
	}

	paddingLength := int(pad[0] % 4)

	buf := &bytes.Buffer{}

	if err := binary.Write(buf, binary.LittleEndian, uint32(len(packet)+paddingLength)); err != nil {
		return fmt.Errorf("cannot write packet length: %w", err)
	}

	buf.Write(packet)
	buf.Write(make([]byte, paddingLength))

	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("cannot send packet: %w", err)
	}

	return nil
}

// packetConn is one logical middle-proxy stream: either a
// dedicated *Conn (one middle-proxy TCP connection per client) or
// a *Stream (one of up to N streams multiplexed over a shared
// middle-proxy connection). Both satisfy it, so Pump relays either
// one unchanged. For a Stream, pings are answered by the shared
// connection's reader and never reach ReadResponse, and Close only
// detaches the stream instead of closing the TCP connection.
type packetConn interface {
	WritePacket(packet []byte, quick bool) error
	ReadResponse() (*ProxyResponse, error)
	WritePong(pingID uint64) error
	Close() error
}

// Pump relays packets between a client connection and a middle-proxy
// connection: client packets are wrapped in ProxyRequests upstream,
// ProxyResponses are unwrapped and written back to the client
// downstream. It returns when either direction ends or fails, and
// closes both connections on exit.
//
// This is the v2 replacement for v1's proxy/middle.go
// (middleConnection / middlePipe). With a *Stream it relays one of
// the streams multiplexed over a shared middle-proxy connection,
// as v1's hub did; with a dedicated *Conn it relays the whole
// connection.
func Pump(ctx context.Context, client essentials.Conn, middleConn packetConn, logger Logger) error {
	closeOnce := &sync.Once{}
	closeBoth := func() {
		closeOnce.Do(func() {
			client.Close()     //nolint: errcheck
			middleConn.Close() //nolint: errcheck
		})
	}

	errCh := make(chan error, 2)

	go func() {
		errCh <- pumpUpstream(ctx, client, middleConn, logger, closeBoth)
	}()

	go func() {
		errCh <- pumpDownstream(ctx, client, middleConn, logger, closeBoth)
	}()

	// The first direction to finish decides the outcome; closing
	// both connections unblocks the other one, then we wait for it.
	err := <-errCh
	closeBoth()

	<-errCh

	return err
}

func pumpUpstream(ctx context.Context, client essentials.Conn, middleConn packetConn, logger Logger, closeBoth func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		packet, quick, err := ReadClientPacket(client)
		if err != nil {
			logger.Info("middle proxy: cannot read client packet")
			closeBoth()

			return err
		}

		if err := middleConn.WritePacket(packet, quick); err != nil {
			logger.Info("middle proxy: cannot send packet to Telegram")
			closeBoth()

			return err
		}
	}
}

func pumpDownstream(ctx context.Context, client essentials.Conn, middleConn packetConn, logger Logger, closeBoth func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		resp, err := middleConn.ReadResponse()
		if err != nil {
			// A response with an unknown tag means the frame
			// itself parsed fine, so the stream is still
			// synchronized: log it and wait for the next one
			// instead of killing the connection.
			if errors.Is(err, ErrUnknownProxyResponseTag) {
				logger.Info("middle proxy: unknown response tag, skipping")

				continue
			}

			logger.Info("middle proxy: cannot read response from Telegram")
			closeBoth()

			return err
		}

		switch resp.Type {
		case ProxyResponseTypePing:
			if err := middleConn.WritePong(resp.PingID); err != nil {
				logger.Info("middle proxy: cannot send pong to Telegram")
				closeBoth()

				return err
			}

			continue
		case ProxyResponseTypeCloseExt:
			logger.Info("middle proxy: connection closed by Telegram")
			closeBoth()

			return fmt.Errorf("middle proxy closed the connection")
		}

		if err := WriteClientPacket(client, resp.Payload, resp.Type == ProxyResponseTypeSimpleAck); err != nil {
			logger.Info("middle proxy: cannot send packet to client")
			closeBoth()

			return err
		}
	}
}
