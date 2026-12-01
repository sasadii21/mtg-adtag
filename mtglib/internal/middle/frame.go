package middle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"sync"
)

const (
	mtprotoFrameMinMessageLength = 12
	mtprotoFrameMaxMessageLength = 16777216
)

var mtprotoFramePadding = []byte{0x04, 0x00, 0x00, 0x00}

// mtprotoFrame converts a byte stream to MTProto frames and back.
// The frame format (from mtg v1, wrappers/packet/mtproto_frame.go) is:
//
//	[ MSGLEN(4) | SEQNO(4) | MSG(...) | CRC32(4) ]
//
// MSGLEN is the length of MSGLEN + SEQNO + MSG + CRC32. SEQNO is a
// per-direction counter that starts at the value given to
// NewMTProtoFrame and increments by one per frame; the peer must
// send frames with the same sequence. CRC32 is the IEEE checksum of
// MSGLEN + SEQNO + MSG.
//
// Note the frame itself carries NO padding. That is deliberate and
// differs from the v1 code, which padded every frame to a multiple
// of 16 bytes: the nonce frame is sent in plaintext, so padding it
// would leave stray plaintext bytes in the stream at the exact
// moment the stream switches to AES-CBC, corrupting the first
// cipher block (telemt, another production middle-proxy
// implementation, sends the nonce frame unpadded for the same
// reason; its build_rpc_frame has no padding and its
// read_rpc_frame_plaintext reads exactly total_len bytes). Padding
// to a 16-byte multiple happens only inside the encryption layer
// (blockCipherConn.Write), where the pad bytes are encrypted along
// with the frame. Read tolerates those bytes: a frame's trailing pad
// shows up as leading 0x04 0x00 0x00 0x00 words on the next Read
// and is skipped there — a real frame length can never be 4, so a
// 4-byte word can only be padding.
//
// The frame is safe for one concurrent reader and one concurrent
// writer (the two directions use independent sequence numbers and
// locks), which is how the packet pump uses it.
type mtprotoFrame struct {
	rw io.ReadWriter

	readMu     sync.Mutex
	writeMu    sync.Mutex
	readSeqNo  int32
	writeSeqNo int32
}

// NewMTProtoFrame wraps rw with MTProto framing. seqNo is the
// initial sequence number for both directions.
func NewMTProtoFrame(rw io.ReadWriter, seqNo int32) *mtprotoFrame {
	return &mtprotoFrame{
		rw:         rw,
		readSeqNo:  seqNo,
		writeSeqNo: seqNo,
	}
}

// Read reads one MTProto frame and returns its message payload.
func (f *mtprotoFrame) Read() ([]byte, error) {
	f.readMu.Lock()
	defer f.readMu.Unlock()

	buf := &bytes.Buffer{}
	sum := crc32.NewIEEE()
	writer := io.MultiWriter(buf, sum)

	for {
		buf.Reset()
		sum.Reset()

		if _, err := io.CopyN(writer, f.rw, 4); err != nil {
			return nil, fmt.Errorf("cannot read frame padding: %w", err)
		}

		if !bytes.Equal(buf.Bytes(), mtprotoFramePadding) {
			break
		}
	}

	messageLength := binary.LittleEndian.Uint32(buf.Bytes())

	if messageLength%4 != 0 || messageLength < mtprotoFrameMinMessageLength ||
		messageLength > mtprotoFrameMaxMessageLength {
		return nil, fmt.Errorf("incorrect frame message length %d", messageLength)
	}

	buf.Reset()

	if _, err := io.CopyN(writer, f.rw, int64(messageLength)-4-4); err != nil {
		return nil, fmt.Errorf("cannot read the message frame: %w", err)
	}

	var seqNo int32

	if err := binary.Read(buf, binary.LittleEndian, &seqNo); err != nil {
		return nil, fmt.Errorf("cannot read sequence number: %w", err)
	}

	data, err := io.ReadAll(buf)
	if err != nil {
		return nil, fmt.Errorf("cannot read frame data: %w", err)
	}

	buf.Reset()

	if _, err := io.CopyN(buf, f.rw, 4); err != nil {
		return nil, fmt.Errorf("cannot read checksum: %w", err)
	}

	checksum := binary.LittleEndian.Uint32(buf.Bytes())
	if checksum != sum.Sum32() {
		return nil, fmt.Errorf("CRC32 checksum mismatch: wait for %d, got %d", sum.Sum32(), checksum)
	}

	// The sequence number is checked only after the whole frame
	// (including its checksum) has been consumed. Checking it
	// earlier would leave trailing bytes in the stream and could
	// deadlock a synchronous peer that is still writing them.
	if seqNo != f.readSeqNo {
		return nil, fmt.Errorf("unexpected sequence number %d (wait for %d)", seqNo, f.readSeqNo)
	}

	f.readSeqNo++

	return data, nil
}

// Write writes one MTProto frame carrying p. It writes exactly
// 4 + 4 + len(p) + 4 bytes — no padding (see the type comment:
// padding to a 16-byte multiple is the encryption layer's job).
func (f *mtprotoFrame) Write(p []byte) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	messageLength := 4 + 4 + len(p) + 4

	buf := &bytes.Buffer{}

	if err := binary.Write(buf, binary.LittleEndian, uint32(messageLength)); err != nil {
		return fmt.Errorf("cannot write frame length: %w", err)
	}

	if err := binary.Write(buf, binary.LittleEndian, f.writeSeqNo); err != nil {
		return fmt.Errorf("cannot write frame sequence number: %w", err)
	}

	buf.Write(p)

	checksum := crc32.ChecksumIEEE(buf.Bytes())
	if err := binary.Write(buf, binary.LittleEndian, checksum); err != nil {
		return fmt.Errorf("cannot write frame checksum: %w", err)
	}

	f.writeSeqNo++

	_, err := f.rw.Write(buf.Bytes())

	return err
}
