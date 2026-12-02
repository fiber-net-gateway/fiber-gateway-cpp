package servercases

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"fiber-gateway-cpp/http2_harness/internal/h2util"
)

type ServerReport struct {
	CaseID          string                  `json:"case_id"`
	OK              bool                    `json:"ok"`
	Detail          string                  `json:"detail"`
	ObservedError   h2util.ErrorObservation `json:"observed_error"`
	Connections     int                     `json:"connections"`
	StreamsHandled  int                     `json:"streams_handled"`
	MaxConcurrent   int                     `json:"max_concurrent"`
	WindowViolated  bool                    `json:"window_violated"`
	ReqBodyBytes    int                     `json:"req_body_bytes"`
	ReqBodySha256   string                  `json:"req_body_sha256"`
	PingAckMatched  bool                    `json:"ping_ack_matched"`
	PromisedRstCode string                  `json:"promised_rst_code"`
}

func Run(caseID, listenAddr, certFile, keyFile string, timeoutSec int) (*ServerReport, error) {
	var ln net.Listener
	var err error
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load cert/key: %w", err)
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
			MinVersion:   tls.VersionTLS12,
		}
		ln, err = tls.Listen("tcp", listenAddr, tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("tls listen: %w", err)
		}
	} else {
		ln, err = net.Listen("tcp", listenAddr)
		if err != nil {
			return nil, fmt.Errorf("tcp listen: %w", err)
		}
	}
	defer func() { _ = ln.Close() }()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	fmt.Printf("READY {\"port\":%d}\n", tcpAddr.Port)

	rep := &ServerReport{CaseID: caseID}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	if tl, ok := ln.(interface{ SetDeadline(time.Time) error }); ok {
		_ = tl.SetDeadline(deadline)
	}

	// C-D6-05 expects 2 connections (original GOAWAY connection + failover connection).
	if caseID == "C-D6-05" {
		err = runPoolGoawayFailover(ln, rep, deadline)
		return rep, err
	}

	conn, err := ln.Accept()
	if err != nil {
		return rep, fmt.Errorf("accept: %w", err)
	}
	rep.Connections = 1
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(deadline)

	switch caseID {
	case "C-D1-04":
		err = caseBadPreface(conn, rep)
	case "C-D2-02":
		err = caseDuplexEcho(conn, rep)
	case "C-D2-03":
		err = caseZeroDataEndStream(conn, rep)
	case "C-D3-01":
		err = caseHpackDynamicTable(conn, rep)
	case "C-D3-02":
		err = caseSplitContinuationPadded(conn, rep)
	case "C-D3-03":
		err = caseLargeRequestHeaders(conn, rep)
	case "C-D3-04":
		err = caseOversizedResponseHeader(conn, rep)
	case "C-D3-05":
		err = caseMalformedResponseHeaders(conn, rep)
	case "C-D4-01":
		err = caseInformational1xx(conn, rep)
	case "C-D4-02":
		err = caseTrailers(conn, rep)
	case "C-D4-03":
		err = caseConnectTunnel(conn, rep, false)
	case "C-D4-04-enabled":
		err = caseConnectTunnel(conn, rep, true)
	case "C-D4-04-disabled":
		err = caseExtConnectDisabled(conn, rep)
	case "C-D5-01":
		err = caseTinyUploadWindow(conn, rep)
	case "C-D5-02":
		err = caseNegativeWindowRecovery(conn, rep)
	case "C-D5-04-zero":
		err = caseWindowUpdateZero(conn, rep)
	case "C-D5-04-overflow":
		err = caseWindowUpdateOverflow(conn, rep)
	case "C-D6-02":
		err = caseDynamicMaxConcurrentStreams(conn, rep)
	case "C-D6-03":
		err = caseRstStreamIsolation(conn, rep)
	case "C-D6-04":
		err = caseServerPing(conn, rep)
	case "C-D7-01":
		err = caseSettingsEnablePush1(conn, rep)
	case "C-D7-02":
		err = casePreAckPushPromise(conn, rep)
	case "C-D7-03":
		err = casePostAckPushPromise(conn, rep)
	case "C-D7-04-cont":
		err = caseInterleavedContinuation(conn, rep)
	case "C-D7-04-framesize":
		err = caseOversizedFrame(conn, rep)
	case "C-D7-04-idle":
		err = caseDataOnIdleStream(conn, rep)
	case "C-D7-05":
		err = caseUnknownFramesIgnored(conn, rep)
	case "C-D8-01":
		err = caseMidResponseReset(conn, rep)
	default:
		return rep, fmt.Errorf("unknown server case: %s", caseID)
	}
	return rep, err
}

func serverHandshake(conn net.Conn, settings ...http2.Setting) (*http2.Framer, error) {
	if err := h2util.ReadClientPreface(conn); err != nil {
		return nil, err
	}
	fr := h2util.NewFramer(conn)
	if err := fr.WriteSettings(settings...); err != nil {
		return nil, err
	}
	// Read client's initial SETTINGS and ACK it.
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil, err
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if err := fr.WriteSettingsAck(); err != nil {
				return nil, err
			}
			return fr, nil
		}
	}
}

func readFirstRequest(fr *http2.Framer, dec *hpack.Decoder) (uint32, []hpack.HeaderField, []byte, []hpack.HeaderField, error) {
	var sid uint32
	var reqHeaders []hpack.HeaderField
	var reqTrailers []hpack.HeaderField
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return sid, reqHeaders, body.Bytes(), reqTrailers, err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !v.IsAck() {
				_ = fr.WritePing(true, v.Data)
			}
		case *http2.WindowUpdateFrame:
		case *http2.HeadersFrame:
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, v)
			if err != nil {
				return v.StreamID, reqHeaders, body.Bytes(), reqTrailers, err
			}
			if sid == 0 {
				sid = v.StreamID
				reqHeaders = hdrs
			} else if v.StreamID == sid {
				reqTrailers = hdrs
			}
			if v.StreamEnded() {
				return sid, reqHeaders, body.Bytes(), reqTrailers, nil
			}
		case *http2.DataFrame:
			data := v.Data()
			body.Write(data)
			if len(data) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(data)))
				_ = fr.WriteWindowUpdate(v.StreamID, uint32(len(data)))
			}
			if v.StreamEnded() {
				return sid, reqHeaders, body.Bytes(), reqTrailers, nil
			}
		}
	}
}

func waitGracefulClose(conn net.Conn, fr *http2.Framer) {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if _, ok := f.(*http2.GoAwayFrame); ok {
			return
		}
	}
}

// C-D1-04: send HTTP/1.1 garbage instead of HTTP/2 SETTINGS.
func caseBadPreface(conn net.Conn, rep *ServerReport) error {
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	time.Sleep(150 * time.Millisecond)
	rep.OK = true
	rep.Detail = "sent non-H2 HTTP/1.1 response"
	return nil
}

// C-D2-02: full-duplex streaming echo (interleaved read/write, respecting client flow-control windows).
func caseDuplexEcho(conn net.Conn, rep *ServerReport) error {
	if err := h2util.ReadClientPreface(conn); err != nil {
		return err
	}
	fr := h2util.NewFramer(conn)
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	clientStreamWin := 65535
	clientConnWin := 65535
	// Read client's initial SETTINGS and ACK it.
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			_ = sf.ForeachSetting(func(s http2.Setting) error {
				if s.ID == http2.SettingInitialWindowSize {
					clientStreamWin = int(s.Val)
				}
				return nil
			})
			if err := fr.WriteSettingsAck(); err != nil {
				return err
			}
			break
		}
		if wu, ok := f.(*http2.WindowUpdateFrame); ok && wu.StreamID == 0 {
			clientConnWin += int(wu.Increment)
		}
	}

	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var sid uint32
	headersSent := false
	reqEnded := false
	totalBytes := 0
	var bodyBuf bytes.Buffer
	var pendingOut []byte

	flushPending := func() error {
		if !headersSent {
			return nil
		}
		for len(pendingOut) > 0 {
			avail := min(clientStreamWin, clientConnWin)
			if avail <= 0 {
				return nil
			}
			n := min(len(pendingOut), min(avail, 16384))
			isLast := reqEnded && n == len(pendingOut)
			if err := fr.WriteData(sid, isLast, pendingOut[:n]); err != nil {
				return err
			}
			pendingOut = pendingOut[n:]
			clientStreamWin -= n
			clientConnWin -= n
		}
		if reqEnded && len(pendingOut) == 0 {
			return nil
		}
		return nil
	}

	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.WindowUpdateFrame:
			if v.StreamID == 0 {
				clientConnWin += int(v.Increment)
			} else if v.StreamID == sid {
				clientStreamWin += int(v.Increment)
			}
			if err := flushPending(); err != nil {
				return err
			}
			if reqEnded && len(pendingOut) == 0 {
				rep.StreamsHandled = 1
				rep.ReqBodyBytes = totalBytes
				rep.ReqBodySha256 = h2util.Sha256Hex(bodyBuf.Bytes())
				rep.OK = true
				rep.Detail = fmt.Sprintf("duplex_echo bytes=%d", totalBytes)
				waitGracefulClose(conn, fr)
				return nil
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sid = v.StreamID
			blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
				{Name: ":status", Value: "200"},
				{Name: "content-type", Value: "application/octet-stream"},
			})
			if err := fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      sid,
				BlockFragment: blk,
				EndHeaders:    true,
				EndStream:     v.StreamEnded(),
			}); err != nil {
				return err
			}
			headersSent = true
			if v.StreamEnded() {
				rep.StreamsHandled = 1
				rep.OK = true
				rep.Detail = "duplex echo 0 bytes"
				waitGracefulClose(conn, fr)
				return nil
			}
		case *http2.DataFrame:
			if !headersSent || v.StreamID != sid {
				return fmt.Errorf("unexpected DATA on stream %d", v.StreamID)
			}
			data := v.Data()
			bodyBuf.Write(data)
			pendingOut = append(pendingOut, data...)
			totalBytes += len(data)
			if len(data) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(data)))
				_ = fr.WriteWindowUpdate(sid, uint32(len(data)))
			}
			if v.StreamEnded() {
				reqEnded = true
				if len(pendingOut) == 0 {
					if err := fr.WriteData(sid, true, nil); err != nil {
						return err
					}
				}
			}
			if err := flushPending(); err != nil {
				return err
			}
			if reqEnded && len(pendingOut) == 0 {
				rep.StreamsHandled = 1
				rep.ReqBodyBytes = totalBytes
				rep.ReqBodySha256 = h2util.Sha256Hex(bodyBuf.Bytes())
				rep.OK = true
				rep.Detail = fmt.Sprintf("duplex_echo bytes=%d", totalBytes)
				waitGracefulClose(conn, fr)
				return nil
			}
		}
	}
}

// C-D2-03: HEADERS without END_STREAM followed by 0-byte DATA + END_STREAM.
func caseZeroDataEndStream(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "x-zero-data", Value: "1"},
	})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: blk,
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		return err
	}
	if err := fr.WriteData(sid, true, nil); err != nil {
		return err
	}
	rep.StreamsHandled = 1
	rep.OK = true
	rep.Detail = "sent 0-byte DATA + END_STREAM"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D3-01: High-reuse HPACK dynamic table responses + dynamic table size update across 6 streams.
func caseHpackDynamicTable(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	for i := 0; i < 6; i++ {
		sid, _, _, _, err := readFirstRequest(fr, dec)
		if err != nil {
			return err
		}
		if i == 2 {
			enc.SetMaxDynamicTableSize(512)
		} else if i == 4 {
			enc.SetMaxDynamicTableSize(4096)
		}
		blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
			{Name: ":status", Value: "200"},
			{Name: "x-shared-key", Value: "reusable-dynamic-value-0123456789abcdef"},
			{Name: "x-stream-seq", Value: fmt.Sprintf("seq-%d", i)},
			{Name: "x-dynamic-custom", Value: fmt.Sprintf("val-%d-repeated-token", i%2)},
		})
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      sid,
			BlockFragment: blk,
			EndHeaders:    true,
			EndStream:     false,
		}); err != nil {
			return err
		}
		if err := fr.WriteData(sid, true, []byte(fmt.Sprintf("ok-%d", i))); err != nil {
			return err
		}
		rep.StreamsHandled++
	}
	rep.OK = true
	rep.Detail = fmt.Sprintf("hpack_dynamic streams=%d", rep.StreamsHandled)
	waitGracefulClose(conn, fr)
	return nil
}

// C-D3-02: Response HEADERS + 3 CONTINUATION frames with PADDED flag.
func caseSplitContinuationPadded(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	fields := []hpack.HeaderField{{Name: ":status", Value: "200"}}
	for i := 0; i < 24; i++ {
		fields = append(fields, hpack.HeaderField{
			Name:  fmt.Sprintf("x-cont-%02d", i),
			Value: fmt.Sprintf("continuation-header-value-%02d-abcdef", i),
		})
	}
	blk := h2util.EncodeHeaders(enc, &hbuf, fields)
	if err := h2util.WriteSplitHeaders(conn, sid, blk, 4, 17, false); err != nil {
		return err
	}
	// Also send PADDED DATA frame.
	payload := append([]byte{11}, []byte("padded-body")...)
	payload = append(payload, make([]byte, 11)...)
	if err := h2util.WriteRawFrame(conn, http2.FrameData, http2.FlagDataPadded|http2.FlagDataEndStream, sid, payload); err != nil {
		return err
	}
	rep.StreamsHandled = 1
	rep.OK = true
	rep.Detail = "sent HEADERS(PADDED)+3 CONTINUATION+DATA(PADDED)"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D3-03: Client sends 200 large headers (splitting across HEADERS + CONTINUATION).
func caseLargeRequestHeaders(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, hdrs, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	matched := 0
	for _, h := range hdrs {
		if len(h.Name) > 13 && h.Name[:13] == "x-client-hdr-" && len(h.Value) == 128 {
			matched++
		}
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "x-received-count", Value: fmt.Sprintf("%d", matched)},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: blk,
		EndHeaders:    true,
		EndStream:     true,
	})
	rep.StreamsHandled = 1
	rep.OK = matched == 200
	rep.Detail = fmt.Sprintf("decoded_large_req_headers=%d/200", matched)
	waitGracefulClose(conn, fr)
	return nil
}

// C-D3-04: Server sends response header field exceeding client's max_header_field_size.
func caseOversizedResponseHeader(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "x-too-big", Value: string(bytes.Repeat([]byte("A"), 2048))},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: blk,
		EndHeaders:    true,
		EndStream:     true,
	})
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("goaway=%v(%s) rst=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.RstSeen, rep.ObservedError.RstCode)
	return nil
}

// C-D3-05: Server sends malformed response headers (missing :status).
func caseMalformedResponseHeaders(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: "x-no-status", Value: "bad"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: blk,
		EndHeaders:    true,
		EndStream:     true,
	})
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("goaway=%v(%s) rst=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.RstSeen, rep.ObservedError.RstCode)
	return nil
}

// C-D4-01: Server sends 100 + 103 Informational then 200 Final + body.
func caseInformational1xx(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	for _, info := range [][]hpack.HeaderField{
		{{Name: ":status", Value: "100"}},
		{{Name: ":status", Value: "103"}, {Name: "link", Value: "</a.js>; rel=preload"}},
	} {
		blk := h2util.EncodeHeaders(enc, &hbuf, info)
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      sid,
			BlockFragment: blk,
			EndHeaders:    true,
			EndStream:     false,
		}); err != nil {
			return err
		}
	}
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "text/plain"},
	})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      sid,
		BlockFragment: blk,
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		return err
	}
	_ = fr.WriteData(sid, true, []byte("final-after-1xx"))
	rep.StreamsHandled = 1
	rep.OK = true
	rep.Detail = "sent 100 + 103 + 200"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D4-02: Bidirectional trailers (2 sequential requests: with body and trailers-only).
func caseTrailers(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	for i := 0; i < 2; i++ {
		sid, _, body, reqTr, err := readFirstRequest(fr, dec)
		if err != nil {
			return err
		}
		var trEcho bytes.Buffer
		for j, f := range reqTr {
			if j > 0 {
				trEcho.WriteByte(';')
			}
			trEcho.WriteString(f.Name + "=" + f.Value)
		}
		blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
			{Name: ":status", Value: "200"},
			{Name: "trailer", Value: "x-resp-trailer, x-req-trailer-seen"},
		})
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      sid,
			BlockFragment: blk,
			EndHeaders:    true,
			EndStream:     false,
		}); err != nil {
			return err
		}
		if i == 0 && len(body) > 0 {
			if err := fr.WriteData(sid, false, body); err != nil {
				return err
			}
		}
		trBlk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
			{Name: "x-resp-trailer", Value: fmt.Sprintf("done-%d", i)},
			{Name: "x-req-trailer-seen", Value: trEcho.String()},
		})
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      sid,
			BlockFragment: trBlk,
			EndHeaders:    true,
			EndStream:     true,
		}); err != nil {
			return err
		}
		rep.StreamsHandled++
	}
	rep.OK = true
	rep.Detail = "handled body+trailers and trailers-only"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D4-03 / C-D4-04-enabled: Classic CONNECT or Extended CONNECT tunnel echo.
func caseConnectTunnel(conn net.Conn, rep *ServerReport, extended bool) error {
	var settings []http2.Setting
	if extended {
		settings = append(settings, http2.Setting{ID: http2.SettingID(0x8), Val: 1})
	}
	fr, err := serverHandshake(conn, settings...)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var sid uint32
	var gotMethod, gotProto string
	var totalBytes int
	var tunnelBuf bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.WindowUpdateFrame:
		case *http2.HeadersFrame:
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, v)
			if err != nil {
				return err
			}
			sid = v.StreamID
			for _, h := range hdrs {
				if h.Name == ":method" {
					gotMethod = h.Value
				} else if h.Name == ":protocol" {
					gotProto = h.Value
				}
			}
			blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
				{Name: ":status", Value: "200"},
				{Name: "x-tunnel-proto", Value: gotProto},
			})
			if err := fr.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      sid,
				BlockFragment: blk,
				EndHeaders:    true,
				EndStream:     false,
			}); err != nil {
				return err
			}
		case *http2.DataFrame:
			data := append([]byte(nil), v.Data()...)
			tunnelBuf.Write(data)
			totalBytes += len(data)
			if len(data) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(data)))
				_ = fr.WriteWindowUpdate(sid, uint32(len(data)))
			}
			for off := 0; off < len(data) || (len(data) == 0 && v.StreamEnded()); {
				end := min(len(data), off+16384)
				isLast := v.StreamEnded() && end == len(data)
				if err := fr.WriteData(sid, isLast, data[off:end]); err != nil {
					return err
				}
				off = end
				if len(data) == 0 {
					break
				}
			}
			if v.StreamEnded() {
				rep.StreamsHandled = 1
				rep.ReqBodyBytes = totalBytes
				rep.ReqBodySha256 = h2util.Sha256Hex(tunnelBuf.Bytes())
				rep.OK = gotMethod == "CONNECT" && (!extended || gotProto == "websocket") && (extended || gotProto == "")
				rep.Detail = fmt.Sprintf("method=%s proto=%q tunnel_bytes=%d", gotMethod, gotProto, totalBytes)
				waitGracefulClose(conn, fr)
				return nil
			}
		}
	}
}

// C-D4-04-disabled: Server explicitly sends ENABLE_CONNECT_PROTOCOL=0 and serves normal GET.
func caseExtConnectDisabled(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn, http2.Setting{ID: http2.SettingID(0x8), Val: 0})
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
	rep.StreamsHandled = 1
	rep.OK = true
	rep.Detail = "advertised ENABLE_CONNECT_PROTOCOL=0"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D5-01: Tiny INITIAL_WINDOW_SIZE=128 receiving 64 KiB POST upload.
func caseTinyUploadWindow(conn net.Conn, rep *ServerReport) error {
	const initWin = 128
	fr, err := serverHandshake(conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: initWin})
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var sid uint32
	streamWin := initWin
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sid = v.StreamID
		case *http2.DataFrame:
			n := len(v.Data())
			streamWin -= n
			if streamWin < 0 {
				rep.WindowViolated = true
			}
			body.Write(v.Data())
			if n > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(n))
				_ = fr.WriteWindowUpdate(sid, uint32(n))
				streamWin += n
			}
			if v.StreamEnded() {
				sha := h2util.Sha256Hex(body.Bytes())
				blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
					{Name: ":status", Value: "200"},
					{Name: "x-sha256", Value: sha},
				})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
				rep.StreamsHandled = 1
				rep.ReqBodyBytes = body.Len()
				rep.ReqBodySha256 = sha
				rep.OK = !rep.WindowViolated
				rep.Detail = fmt.Sprintf("tiny_win=128 bytes=%d violated=%v", body.Len(), rep.WindowViolated)
				waitGracefulClose(conn, fr)
				return nil
			}
		}
	}
}

// C-D5-02: Shrink SETTINGS_INITIAL_WINDOW_SIZE mid-upload so client stream window goes negative, then recover via WINDOW_UPDATE.
func caseNegativeWindowRecovery(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 8192})
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var sid uint32
	shrunk := false
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sid = v.StreamID
		case *http2.DataFrame:
			n := len(v.Data())
			body.Write(v.Data())
			if !shrunk && body.Len() >= 2048 {
				shrunk = true
				// Shrink initial window to 0 -> client's remaining send window becomes negative!
				_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
				time.Sleep(50 * time.Millisecond)
				// Recover via WINDOW_UPDATE on both connection and stream.
				_ = fr.WriteWindowUpdate(0, 65536)
				_ = fr.WriteWindowUpdate(sid, 65536)
			} else if n > 0 && shrunk {
				_ = fr.WriteWindowUpdate(0, uint32(n))
				_ = fr.WriteWindowUpdate(sid, uint32(n))
			}
			if v.StreamEnded() {
				sha := h2util.Sha256Hex(body.Bytes())
				blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
					{Name: ":status", Value: "200"},
					{Name: "x-sha256", Value: sha},
				})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
				rep.StreamsHandled = 1
				rep.ReqBodyBytes = body.Len()
				rep.ReqBodySha256 = sha
				rep.OK = shrunk
				rep.Detail = fmt.Sprintf("neg_win_recovered bytes=%d shrunk=%v", body.Len(), shrunk)
				waitGracefulClose(conn, fr)
				return nil
			}
		}
	}
}

// C-D5-04-zero: WINDOW_UPDATE with increment=0 on active stream.
func caseWindowUpdateZero(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var payload [4]byte
	_ = h2util.WriteRawFrame(conn, http2.FrameWindowUpdate, 0, sid, payload[:])
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("win_update(0) goaway=%v(%s) rst=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.RstSeen, rep.ObservedError.RstCode)
	return nil
}

// C-D5-04-overflow: Connection WINDOW_UPDATE overflowing 2^31-1.
func caseWindowUpdateOverflow(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	_, _, _, _, err = readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], 0x7fffffff)
	_ = h2util.WriteRawFrame(conn, http2.FrameWindowUpdate, 0, 0, payload[:])
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("win_overflow goaway=%v(%s) rst=%v(%s) closed=%v", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.RstSeen, rep.ObservedError.RstCode, rep.ObservedError.ClosedClean)
	return nil
}

// C-D6-02: MAX_CONCURRENT_STREAMS starts at 2, dynamically expands to 6 mid-flight across 8 requests.
func caseDynamicMaxConcurrentStreams(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 2})
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var mu sync.Mutex
	active := 0
	maxSeen := 0
	limit := 2
	violated := false
	expanded := false
	completed := 0
	var writeMu sync.Mutex
	var wg sync.WaitGroup

	for completed < 8 {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				writeMu.Lock()
				_ = fr.WriteSettingsAck()
				writeMu.Unlock()
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sid := v.StreamID
			mu.Lock()
			active++
			if active > maxSeen {
				maxSeen = active
			}
			if active > limit {
				violated = true
			}
			shouldExpand := !expanded && completed >= 2
			if shouldExpand {
				expanded = true
				limit = 6
			}
			mu.Unlock()
			if shouldExpand {
				writeMu.Lock()
				_ = fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 6})
				writeMu.Unlock()
			}
			wg.Add(1)
			go func(streamID uint32) {
				defer wg.Done()
				time.Sleep(40 * time.Millisecond)
				writeMu.Lock()
				blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: blk, EndHeaders: true, EndStream: false})
				_ = fr.WriteData(streamID, true, []byte("ok"))
				writeMu.Unlock()
				mu.Lock()
				active--
				completed++
				mu.Unlock()
			}(sid)
		case *http2.GoAwayFrame:
			goto done
		}
	}
done:
	wg.Wait()
	rep.StreamsHandled = completed
	rep.MaxConcurrent = maxSeen
	rep.OK = completed == 8 && !violated
	rep.Detail = fmt.Sprintf("completed=%d/8 max_concurrent=%d violated=%v", completed, maxSeen, violated)
	return nil
}

// C-D6-03: 4 concurrent streams; server resets stream 1, client cancels stream 2, streams 3 & 4 succeed.
func caseRstStreamIsolation(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)

	var sids []uint32
	for len(sids) < 4 {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sids = append(sids, v.StreamID)
		}
	}
	// Reset stream #0 (index 0) from server side.
	_ = fr.WriteRSTStream(sids[0], http2.ErrCodeCancel)
	// Send headers + partial data on stream #1 (index 1) so client's cancel-index=1 triggers RST_STREAM.
	blk1 := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sids[1], BlockFragment: blk1, EndHeaders: true, EndStream: false})
	_ = fr.WriteData(sids[1], false, []byte("partial-data"))

	// Wait briefly for client RST_STREAM on sids[1].
	rstFromClient := false
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		if rf, ok := f.(*http2.RSTStreamFrame); ok && rf.StreamID == sids[1] {
			rstFromClient = true
			break
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// Complete streams #2 and #3 cleanly.
	for _, sid := range sids[2:] {
		blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: false})
		_ = fr.WriteData(sid, true, []byte("survivor"))
		rep.StreamsHandled++
	}
	rep.OK = rstFromClient && rep.StreamsHandled == 2
	rep.Detail = fmt.Sprintf("client_rst=%v survivors=%d", rstFromClient, rep.StreamsHandled)
	waitGracefulClose(conn, fr)
	return nil
}

// C-D6-04: Server sends PING and verifies exact 8-byte PING ACK.
func caseServerPing(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	want := [8]byte{'f', 'i', 'b', 'e', 'r', 'H', '2', '!'}
	if err := fr.WritePing(false, want); err != nil {
		return err
	}
	var sid uint32
	for !rep.PingAckMatched || sid == 0 {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if v.IsAck() && v.Data == want {
				rep.PingAckMatched = true
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
				return err
			}
			sid = v.StreamID
		}
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
	rep.StreamsHandled = 1
	rep.OK = rep.PingAckMatched
	rep.Detail = fmt.Sprintf("ping_ack_matched=%v", rep.PingAckMatched)
	waitGracefulClose(conn, fr)
	return nil
}

// C-D6-05: Pool GOAWAY graceful drain on conn 1 (2 in-flight streams complete) + 4 new streams on conn 2.
func runPoolGoawayFailover(ln net.Listener, rep *ServerReport, deadline time.Time) error {
	// Accept connection 1.
	conn1, err := ln.Accept()
	if err != nil {
		return err
	}
	rep.Connections = 1
	_ = conn1.SetDeadline(deadline)

	var wg sync.WaitGroup
	var mu sync.Mutex
	conn1Err := make(chan error, 1)

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = conn1.Close() }()
		fr, err := serverHandshake(conn1)
		if err != nil {
			conn1Err <- err
			return
		}
		dec := hpack.NewDecoder(4096, nil)
		var hbuf bytes.Buffer
		enc := hpack.NewEncoder(&hbuf)

		var inflight []uint32
		for len(inflight) < 2 {
			f, err := fr.ReadFrame()
			if err != nil {
				conn1Err <- err
				return
			}
			switch v := f.(type) {
			case *http2.SettingsFrame:
				if !v.IsAck() {
					_ = fr.WriteSettingsAck()
				}
			case *http2.HeadersFrame:
				if _, err := h2util.ReadHeaderBlock(fr, dec, v); err != nil {
					conn1Err <- err
					return
				}
				inflight = append(inflight, v.StreamID)
			}
		}
		lastID := inflight[len(inflight)-1]
		// Send GOAWAY(last_stream_id=lastID, NO_ERROR) while the 2 streams are still in-flight!
		_ = fr.WriteGoAway(lastID, http2.ErrCodeNo, nil)
		time.Sleep(60 * time.Millisecond)
		for _, sid := range inflight {
			blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: false})
			_ = fr.WriteData(sid, true, []byte("from-conn1"))
			mu.Lock()
			rep.StreamsHandled++
			mu.Unlock()
		}
		waitGracefulClose(conn1, fr)
		conn1Err <- nil
	}()

	// Accept connection 2 (failover for the 4 subsequent requests).
	conn2, err := ln.Accept()
	if err != nil {
		wg.Wait()
		return fmt.Errorf("accept failover conn2: %w", err)
	}
	rep.Connections = 2
	defer func() { _ = conn2.Close() }()
	_ = conn2.SetDeadline(deadline)

	fr2, err := serverHandshake(conn2)
	if err != nil {
		wg.Wait()
		return err
	}
	dec2 := hpack.NewDecoder(4096, nil)
	var hbuf2 bytes.Buffer
	enc2 := hpack.NewEncoder(&hbuf2)

	conn2Streams := 0
	for conn2Streams < 4 {
		f, err := fr2.ReadFrame()
		if err != nil {
			break
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr2.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			if _, err := h2util.ReadHeaderBlock(fr2, dec2, v); err != nil {
				wg.Wait()
				return err
			}
			blk := h2util.EncodeHeaders(enc2, &hbuf2, []hpack.HeaderField{{Name: ":status", Value: "200"}})
			_ = fr2.WriteHeaders(http2.HeadersFrameParam{StreamID: v.StreamID, BlockFragment: blk, EndHeaders: true, EndStream: false})
			_ = fr2.WriteData(v.StreamID, true, []byte("from-conn2"))
			conn2Streams++
			mu.Lock()
			rep.StreamsHandled++
			mu.Unlock()
		case *http2.GoAwayFrame:
			goto done2
		}
	}
done2:
	waitGracefulClose(conn2, fr2)
	wg.Wait()
	if err := <-conn1Err; err != nil {
		return err
	}
	rep.OK = rep.Connections == 2 && rep.StreamsHandled == 6
	rep.Detail = fmt.Sprintf("conns=%d streams=%d/6", rep.Connections, rep.StreamsHandled)
	return nil
}

// C-D7-01: Server sends SETTINGS(ENABLE_PUSH=1).
func caseSettingsEnablePush1(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn, http2.Setting{ID: http2.SettingEnablePush, Val: 1})
	if err != nil {
		return err
	}
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("enable_push=1 goaway=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode)
	return nil
}

// C-D7-02: Pre-ACK in-flight PUSH_PROMISE with HPACK dynamic table entry, then normal response referencing that dynamic entry!
func casePreAckPushPromise(conn net.Conn, rep *ServerReport) error {
	if err := h2util.ReadClientPreface(conn); err != nil {
		return err
	}
	fr := h2util.NewFramer(conn)
	// Send server SETTINGS, but deliberately DO NOT send SETTINGS ACK for client's ENABLE_PUSH=0 yet!
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	var sid uint32
	for sid == 0 {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if hf, ok := f.(*http2.HeadersFrame); ok {
			if _, err := h2util.ReadHeaderBlock(fr, dec, hf); err != nil {
				return err
			}
			sid = hf.StreamID
		}
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	// Push promise inserts ("x-pushed-dyn", "from-pre-ack-push") into dynamic table!
	pushBlk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/pushed"},
		{Name: "x-pushed-dyn", Value: "from-pre-ack-push"},
	})
	if err := fr.WritePushPromise(http2.PushPromiseParam{
		StreamID:      sid,
		PromiseID:     2,
		BlockFragment: pushBlk,
		EndHeaders:    true,
	}); err != nil {
		return err
	}
	// Now ACK client's SETTINGS.
	_ = fr.WriteSettingsAck()

	// Respond to stream 1 referencing the exact same header so Go's HPACK encoder uses the dynamic table index!
	respBlk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "x-pushed-dyn", Value: "from-pre-ack-push"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: respBlk, EndHeaders: true, EndStream: false})
	_ = fr.WriteData(sid, true, []byte("after-pre-ack-push"))

	// Verify client sends RST_STREAM(CANCEL) on promised stream 2.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		if rf, ok := f.(*http2.RSTStreamFrame); ok && rf.StreamID == 2 {
			rep.PromisedRstCode = h2util.ErrCodeName(rf.ErrCode)
			break
		}
		if _, ok := f.(*http2.GoAwayFrame); ok {
			break
		}
	}
	rep.StreamsHandled = 1
	rep.OK = rep.PromisedRstCode == "CANCEL"
	rep.Detail = fmt.Sprintf("promised_stream_2_rst=%s", rep.PromisedRstCode)
	return nil
}

// C-D7-03: Post-ACK PUSH_PROMISE must trigger GOAWAY(PROTOCOL_ERROR).
func casePostAckPushPromise(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn) // sends SETTINGS ACK
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	pushBlk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/illegal-push"},
	})
	_ = fr.WritePushPromise(http2.PushPromiseParam{StreamID: sid, PromiseID: 2, BlockFragment: pushBlk, EndHeaders: true})
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("post_ack_push goaway=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode)
	return nil
}

// C-D7-04-cont: Interleave PING between HEADERS (without END_HEADERS) and CONTINUATION.
func caseInterleavedContinuation(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = h2util.WriteRawFrame(conn, http2.FrameHeaders, 0, sid, blk) // no END_HEADERS
	_ = fr.WritePing(false, [8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("interleaved_cont goaway=%v(%s)", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode)
	return nil
}

// C-D7-04-framesize: Send DATA frame larger than client's MAX_FRAME_SIZE (16384).
func caseOversizedFrame(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: false})
	_ = h2util.WriteRawFrame(conn, http2.FrameData, 0, sid, make([]byte, 16385))
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("oversized_frame goaway=%v(%s) closed=%v", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.ClosedClean)
	return nil
}

// C-D7-04-idle: Send DATA on idle stream 99.
func caseDataOnIdleStream(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	_, _, _, _, err = readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	_ = h2util.WriteRawFrame(conn, http2.FrameData, 0, 99, []byte("illegal"))
	rep.ObservedError = h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.OK = true
	rep.Detail = fmt.Sprintf("idle_stream_data goaway=%v(%s) closed=%v", rep.ObservedError.GoawaySeen, rep.ObservedError.GoawayCode, rep.ObservedError.ClosedClean)
	return nil
}

// C-D7-05: Send PRIORITY_UPDATE (0x10) and unknown frame (0xfe), then normal 200.
func caseUnknownFramesIgnored(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	_ = h2util.WriteRawFrame(conn, http2.FrameType(0x10), 0, 0, []byte{0, 0, 0, 1, 'u', '=', '3'})
	_ = h2util.WriteRawFrame(conn, http2.FrameType(0xfe), 0, sid, []byte("ext-payload"))
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":status", Value: "200"}})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: false})
	_ = fr.WriteData(sid, true, []byte("after-unknown"))
	rep.StreamsHandled = 1
	rep.OK = true
	rep.Detail = "sent PRIORITY_UPDATE + 0xfe + 200"
	waitGracefulClose(conn, fr)
	return nil
}

// C-D8-01: Send partial response then abruptly close TCP connection.
func caseMidResponseReset(conn net.Conn, rep *ServerReport) error {
	fr, err := serverHandshake(conn)
	if err != nil {
		return err
	}
	dec := hpack.NewDecoder(4096, nil)
	sid, _, _, _, err := readFirstRequest(fr, dec)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-length", Value: "65536"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: false})
	_ = fr.WriteData(sid, false, []byte("half-body"))
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
	rep.OK = true
	rep.Detail = "closed TCP mid-response"
	return nil
}

func WriteJSON(w io.Writer, rep *ServerReport) error {
	enc := json.NewEncoder(w)
	return enc.Encode(rep)
}
