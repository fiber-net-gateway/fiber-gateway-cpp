package h2util

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func DeterministicBytes(size int, seed uint64) []byte {
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15
	}
	state := seed
	out := make([]byte, size)
	pos := 0
	var wordBuf [8]byte
	for pos < size {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		word := state * 0x2545f4914f6cdd1d
		binary.LittleEndian.PutUint64(wordBuf[:], word)
		take := min(8, size-pos)
		copy(out[pos:pos+take], wordBuf[:take])
		pos += take
	}
	return out
}

func Sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func ReadClientPreface(conn net.Conn) error {
	buf := make([]byte, len(ClientPreface))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != ClientPreface {
		return fmt.Errorf("bad client preface: %q", string(buf))
	}
	return nil
}

func NewFramer(conn net.Conn) *http2.Framer {
	fr := http2.NewFramer(conn, conn)
	fr.SetMaxReadFrameSize(1 << 20)
	fr.AllowIllegalWrites = true
	fr.AllowIllegalReads = true
	return fr
}

func EncodeHeaders(enc *hpack.Encoder, buf *bytes.Buffer, fields []hpack.HeaderField) []byte {
	buf.Reset()
	for _, f := range fields {
		_ = enc.WriteField(f)
	}
	out := make([]byte, buf.Len())
	copy(out, buf.Bytes())
	return out
}

func WriteRawFrame(w io.Writer, ftype http2.FrameType, flags http2.Flags, streamID uint32, payload []byte) error {
	var hdr [9]byte
	l := len(payload)
	hdr[0] = byte(l >> 16)
	hdr[1] = byte(l >> 8)
	hdr[2] = byte(l)
	hdr[3] = byte(ftype)
	hdr[4] = byte(flags)
	binary.BigEndian.PutUint32(hdr[5:9], streamID&0x7fffffff)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadHeaderBlock reads a HEADERS frame and any following CONTINUATION frames, decoding them via dec.
func ReadHeaderBlock(fr *http2.Framer, dec *hpack.Decoder, first *http2.HeadersFrame) ([]hpack.HeaderField, error) {
	var frag bytes.Buffer
	frag.Write(first.HeaderBlockFragment())
	ended := first.HeadersEnded()
	sid := first.StreamID
	for !ended {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil, err
		}
		cf, ok := f.(*http2.ContinuationFrame)
		if !ok || cf.StreamID != sid {
			return nil, fmt.Errorf("expected CONTINUATION on stream %d, got %T on %d", sid, f, f.Header().StreamID)
		}
		frag.Write(cf.HeaderBlockFragment())
		ended = cf.HeadersEnded()
	}
	return dec.DecodeFull(frag.Bytes())
}

// WriteSplitHeaders writes a header block split into HEADERS + (parts-1) CONTINUATION frames,
// optionally with PADDED flag on the initial HEADERS frame.
func WriteSplitHeaders(w io.Writer, streamID uint32, block []byte, parts int, padLen byte, endStream bool) error {
	if parts < 1 {
		parts = 1
	}
	chunkSize := (len(block) + parts - 1) / parts
	if chunkSize < 1 {
		chunkSize = 1
	}
	pos := 0
	for i := 0; i < parts && (pos < len(block) || i == 0); i++ {
		end := min(len(block), pos+chunkSize)
		if i == parts-1 {
			end = len(block)
		}
		frag := block[pos:end]
		pos = end
		isLast := (pos >= len(block))
		if i == 0 {
			var flags http2.Flags
			if endStream {
				flags |= http2.FlagHeadersEndStream
			}
			if isLast {
				flags |= http2.FlagHeadersEndHeaders
			}
			var payload bytes.Buffer
			if padLen > 0 {
				flags |= http2.FlagHeadersPadded
				payload.WriteByte(padLen)
			}
			payload.Write(frag)
			if padLen > 0 {
				payload.Write(make([]byte, padLen))
			}
			if err := WriteRawFrame(w, http2.FrameHeaders, flags, streamID, payload.Bytes()); err != nil {
				return err
			}
		} else {
			var flags http2.Flags
			if isLast {
				flags |= http2.FlagContinuationEndHeaders
			}
			if err := WriteRawFrame(w, http2.FrameContinuation, flags, streamID, frag); err != nil {
				return err
			}
		}
	}
	return nil
}

type ErrorObservation struct {
	GoawaySeen   bool   `json:"goaway_seen"`
	GoawayCode   string `json:"goaway_code"`
	RstSeen      bool   `json:"rst_seen"`
	RstStreamID  uint32 `json:"rst_stream_id"`
	RstCode      string `json:"rst_code"`
	ClosedClean  bool   `json:"closed_clean"`
	ReadErr      string `json:"read_err"`
}

func ErrCodeName(c http2.ErrCode) string {
	switch c {
	case http2.ErrCodeNo:
		return "NO_ERROR"
	case http2.ErrCodeProtocol:
		return "PROTOCOL_ERROR"
	case http2.ErrCodeInternal:
		return "INTERNAL_ERROR"
	case http2.ErrCodeFlowControl:
		return "FLOW_CONTROL_ERROR"
	case http2.ErrCodeSettingsTimeout:
		return "SETTINGS_TIMEOUT"
	case http2.ErrCodeStreamClosed:
		return "STREAM_CLOSED"
	case http2.ErrCodeFrameSize:
		return "FRAME_SIZE_ERROR"
	case http2.ErrCodeRefusedStream:
		return "REFUSED_STREAM"
	case http2.ErrCodeCancel:
		return "CANCEL"
	case http2.ErrCodeCompression:
		return "COMPRESSION_ERROR"
	case http2.ErrCodeConnect:
		return "CONNECT_ERROR"
	case http2.ErrCodeEnhanceYourCalm:
		return "ENHANCE_YOUR_CALM"
	case http2.ErrCodeInadequateSecurity:
		return "INADEQUATE_SECURITY"
	case http2.ErrCodeHTTP11Required:
		return "HTTP_1_1_REQUIRED"
	default:
		return fmt.Sprintf("UNKNOWN(0x%x)", uint32(c))
	}
}

// WaitPeerError reads frames until the peer sends GOAWAY, RST_STREAM, closes the connection, or timeout expires.
func WaitPeerError(conn net.Conn, fr *http2.Framer, timeout time.Duration) ErrorObservation {
	var obs ErrorObservation
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			if err == io.EOF {
				obs.ClosedClean = true
			} else {
				obs.ReadErr = err.Error()
			}
			return obs
		}
		switch v := f.(type) {
		case *http2.GoAwayFrame:
			obs.GoawaySeen = true
			obs.GoawayCode = ErrCodeName(v.ErrCode)
			return obs
		case *http2.RSTStreamFrame:
			obs.RstSeen = true
			obs.RstStreamID = v.StreamID
			obs.RstCode = ErrCodeName(v.ErrCode)
			return obs
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !v.IsAck() {
				_ = fr.WritePing(true, v.Data)
			}
		}
	}
}
