package clientcases

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"fiber-gateway-cpp/http2_harness/internal/h2util"
)

type ClientReport struct {
	CaseID        string                  `json:"case_id"`
	OK            bool                    `json:"ok"`
	L1OK          *bool                   `json:"l1_ok,omitempty"`
	L2OK          *bool                   `json:"l2_ok,omitempty"`
	ExpectedCode  string                  `json:"expected_code,omitempty"`
	ObservedCode  string                  `json:"observed_code,omitempty"`
	Detail        string                  `json:"detail"`
	ObservedError h2util.ErrorObservation `json:"observed_error"`
}

func dialTarget(target, caFile string, useTLS bool) (net.Conn, error) {
	if !useTLS {
		return net.DialTimeout("tcp", target, 5*time.Second)
	}
	tlsCfg := &tls.Config{
		ServerName: "localhost",
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12,
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("failed to parse CA cert")
		}
		tlsCfg.RootCAs = pool
	} else {
		tlsCfg.InsecureSkipVerify = true
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", target, tlsCfg)
}

func clientHandshake(conn net.Conn, settings ...http2.Setting) (*http2.Framer, map[http2.SettingID]uint32, error) {
	if _, err := conn.Write([]byte(h2util.ClientPreface)); err != nil {
		return nil, nil, err
	}
	fr := h2util.NewFramer(conn)
	if err := fr.WriteSettings(settings...); err != nil {
		return nil, nil, err
	}
	peerSettings := make(map[http2.SettingID]uint32)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil, nil, err
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = v.ForeachSetting(func(s http2.Setting) error {
					peerSettings[s.ID] = s.Val
					return nil
				})
				if err := fr.WriteSettingsAck(); err != nil {
					return nil, nil, err
				}
				return fr, peerSettings, nil
			}
		case *http2.WindowUpdateFrame:
		}
	}
}

type respData struct {
	infoStatuses []string
	infoHeaders  [][]hpack.HeaderField
	status       string
	headers      []hpack.HeaderField
	body         bytes.Buffer
	trailers     []hpack.HeaderField
	rstCode      string
}

func readStreamResponse(fr *http2.Framer, dec *hpack.Decoder, targetStream uint32) (*respData, error) {
	out := &respData{}
	gotFinal := false
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return out, err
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
		case *http2.RSTStreamFrame:
			if v.StreamID == targetStream {
				out.rstCode = h2util.ErrCodeName(v.ErrCode)
				return out, nil
			}
		case *http2.GoAwayFrame:
			return out, fmt.Errorf("unexpected GOAWAY(%s)", h2util.ErrCodeName(v.ErrCode))
		case *http2.HeadersFrame:
			if v.StreamID != targetStream {
				continue
			}
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, v)
			if err != nil {
				return out, err
			}
			var st string
			for _, h := range hdrs {
				if h.Name == ":status" {
					st = h.Value
					break
				}
			}
			if !gotFinal {
				if strings.HasPrefix(st, "1") && len(st) == 3 {
					out.infoStatuses = append(out.infoStatuses, st)
					out.infoHeaders = append(out.infoHeaders, hdrs)
				} else {
					gotFinal = true
					out.status = st
					out.headers = hdrs
				}
			} else {
				out.trailers = hdrs
			}
			if v.StreamEnded() {
				return out, nil
			}
		case *http2.DataFrame:
			if v.StreamID != targetStream {
				continue
			}
			d := v.Data()
			out.body.Write(d)
			if len(d) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(d)))
				_ = fr.WriteWindowUpdate(targetStream, uint32(len(d)))
			}
			if v.StreamEnded() {
				return out, nil
			}
		}
	}
}

func schemeStr(useTLS bool) string {
	if useTLS {
		return "https"
	}
	return "http"
}

func boolPtr(v bool) *bool { return &v }

func Run(caseID, target, caFile string, useTLS bool, timeoutSec int) (*ClientReport, error) {
	rep := &ClientReport{CaseID: caseID}
	conn, err := dialTarget(target, caFile, useTLS)
	if err != nil {
		return rep, fmt.Errorf("dial %s: %w", target, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(timeoutSec) * time.Second))

	switch caseID {
	case "S-D1-06":
		err = caseBadClientPreface(conn, rep)
	case "S-D2-04":
		err = caseZeroDataEndStream(conn, useTLS, rep)
	case "S-D3-01":
		err = caseDynamicHpackRequest(conn, useTLS, rep)
	case "S-D3-02":
		err = caseSplitRequestContinuation(conn, useTLS, rep)
	case "S-D3-03":
		err = caseLargeServerResponseHeaders(conn, useTLS, rep)
	case "S-D3-04":
		err = casePaddedAndPriorityFrames(conn, useTLS, rep)
	case "S-D3-05":
		err = caseCookieJoining(conn, useTLS, rep)
	case "S-D3-06":
		err = caseOversizedRequestHeader(conn, useTLS, rep)
	case "S-D4-01":
		err = caseServer1xx(conn, useTLS, rep)
	case "S-D4-02":
		err = caseServerTrailersWithBody(conn, useTLS, rep)
	case "S-D4-03":
		err = caseServerTrailersOnly(conn, useTLS, rep)
	case "S-D4-04":
		err = caseServerClassicConnect(conn, rep)
	case "S-D4-05-enabled":
		err = caseServerExtConnect(conn, useTLS, true, rep)
	case "S-D4-05-disabled":
		err = caseServerExtConnect(conn, useTLS, false, rep)
	case "S-D5-01":
		err = caseTinyClientWindow(conn, useTLS, rep)
	case "S-D5-02":
		err = caseServerNegativeWindowRecovery(conn, useTLS, rep)
	case "S-D5-03":
		err = caseServerSlowReadBackpressure(conn, useTLS, rep)
	case "S-D6-02":
		err = caseServerRstIsolation(conn, useTLS, rep)
	case "S-D6-03":
		err = caseClientPing(conn, rep)
	case "S-D6-04-idle":
		err = caseServerIdleGoaway(conn, rep)
	case "S-D7-03":
		err = caseServerUnknownFramesIgnored(conn, useTLS, rep)
	case "S-D7-04":
		err = caseClientSendsPushPromise(conn, rep)
	case "S-D7-05":
		err = caseClientInterleavedContinuation(conn, useTLS, rep)
	case "S-D8-01":
		err = caseClientAbruptReset(conn, useTLS, target, caFile, rep)
	default:
		return rep, fmt.Errorf("unknown client case: %s", caseID)
	}
	return rep, err
}

// S-D1-06: Invalid connection preface on h2c.
func caseBadClientPreface(conn net.Conn, rep *ClientReport) error {
	_, _ = conn.Write([]byte("NOT_AN_HTTP2_PREFACE_1234567890"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	_, err := conn.Read(buf)
	l1 := err != nil
	rep.L1OK = boolPtr(l1)
	rep.OK = l1
	rep.Detail = fmt.Sprintf("rejected_bad_preface=%v read_err=%v", l1, err)
	return nil
}

// S-D2-04: HEADERS(no END_STREAM) + 0-byte DATA(END_STREAM).
func caseZeroDataEndStream(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ping"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: false})
	_ = fr.WriteData(1, true, nil)
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	rep.OK = resp.status == "200" && resp.body.String() == "ok"
	rep.Detail = fmt.Sprintf("status=%s body=%q", resp.status, resp.body.String())
	return nil
}

// S-D3-01: High-reuse HPACK dynamic table across 6 streams with table size changes.
func caseDynamicHpackRequest(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)

	for i := 0; i < 6; i++ {
		sid := uint32(1 + i*2)
		if i == 2 {
			enc.SetMaxDynamicTableSize(256)
		} else if i == 4 {
			enc.SetMaxDynamicTableSize(4096)
		}
		wantVal := fmt.Sprintf("dyn-val-%d-shared", i%2)
		blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
			{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: schemeStr(useTLS)},
			{Name: ":authority", Value: "localhost"},
			{Name: ":path", Value: "/headers-echo"},
			{Name: "x-shared-header", Value: "common-value-0123456789"},
			{Name: "x-dyn-seq", Value: wantVal},
		})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
		resp, err := readStreamResponse(fr, dec, sid)
		if err != nil {
			return err
		}
		if resp.status != "200" || !strings.Contains(resp.body.String(), wantVal) || !strings.Contains(resp.body.String(), "common-value-0123456789") {
			rep.OK = false
			rep.Detail = fmt.Sprintf("stream %d mismatch status=%s body=%s", sid, resp.status, resp.body.String())
			return nil
		}
	}
	rep.OK = true
	rep.Detail = "6 dynamic HPACK streams echoed accurately"
	return nil
}

// S-D3-02: Request HEADERS + 3 CONTINUATION frames.
func caseSplitRequestContinuation(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/headers-echo"},
	}
	for i := 0; i < 12; i++ {
		fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-split-%02d", i), Value: fmt.Sprintf("val-%02d-payload", i)})
	}
	blk := h2util.EncodeHeaders(enc, &hbuf, fields)
	if err := h2util.WriteSplitHeaders(conn, 1, blk, 4, 0, true); err != nil {
		return err
	}
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	allPresent := resp.status == "200"
	for i := 0; i < 12; i++ {
		if !strings.Contains(resp.body.String(), fmt.Sprintf("val-%02d-payload", i)) {
			allPresent = false
		}
	}
	rep.OK = allPresent
	rep.Detail = fmt.Sprintf("status=%s all_12_headers=%v", resp.status, allPresent)
	return nil
}

// S-D3-03: Server emits 200 large headers (HEADERS + CONTINUATION).
func caseLargeServerResponseHeaders(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/large-headers?count=200&vlen=128"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})

	contCount := 0
	var frag bytes.Buffer
	gotEnd := false
	for !gotEnd {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.HeadersFrame:
			if v.StreamID == 1 {
				frag.Write(v.HeaderBlockFragment())
				gotEnd = v.HeadersEnded()
			}
		case *http2.ContinuationFrame:
			if v.StreamID == 1 {
				contCount++
				frag.Write(v.HeaderBlockFragment())
				gotEnd = v.HeadersEnded()
			}
		}
	}
	hdrs, err := dec.DecodeFull(frag.Bytes())
	if err != nil {
		return err
	}
	matched := 0
	for _, h := range hdrs {
		if strings.HasPrefix(h.Name, "x-large-header-") && len(h.Value) == 128 {
			matched++
		}
	}
	rep.OK = matched == 200 && contCount >= 1
	rep.Detail = fmt.Sprintf("decoded=%d/200 continuation_frames=%d", matched, contCount)
	return nil
}

// S-D3-04: PADDED + PRIORITY HEADERS and PADDED DATA.
func casePaddedAndPriorityFrames(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/echo"},
	})
	// Build HEADERS with PADDED (pad=13) + PRIORITY (5 bytes: dep=0, weight=16).
	var hdrPayload bytes.Buffer
	hdrPayload.WriteByte(13)
	hdrPayload.Write([]byte{0, 0, 0, 0, 16})
	hdrPayload.Write(blk)
	hdrPayload.Write(make([]byte, 13))
	flags := http2.FlagHeadersPadded | http2.FlagHeadersPriority | http2.FlagHeadersEndHeaders
	if err := h2util.WriteRawFrame(conn, http2.FrameHeaders, flags, 1, hdrPayload.Bytes()); err != nil {
		return err
	}
	// Send PADDED DATA frame.
	wantBody := "padded-priority-echo-payload"
	var dataPayload bytes.Buffer
	dataPayload.WriteByte(9)
	dataPayload.WriteString(wantBody)
	dataPayload.Write(make([]byte, 9))
	if err := h2util.WriteRawFrame(conn, http2.FrameData, http2.FlagDataPadded|http2.FlagDataEndStream, 1, dataPayload.Bytes()); err != nil {
		return err
	}
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	rep.OK = resp.status == "200" && resp.body.String() == wantBody
	rep.Detail = fmt.Sprintf("status=%s body_match=%v", resp.status, resp.body.String() == wantBody)
	return nil
}

// S-D3-05: Multiple separate cookie headers joined with "; ".
func caseCookieJoining(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/headers-echo"},
		{Name: "cookie", Value: "a=1"},
		{Name: "cookie", Value: "b=2"},
		{Name: "cookie", Value: "c=3"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	body := resp.body.String()
	// Accept either RFC 9113 "; " concatenation or preserved separate cookie entries.
	ok := resp.status == "200" && (strings.Contains(body, "a=1; b=2; c=3") || (strings.Contains(body, `"a=1"`) && strings.Contains(body, `"b=2"`) && strings.Contains(body, `"c=3"`)))
	rep.OK = ok
	rep.Detail = fmt.Sprintf("status=%s body=%s", resp.status, body)
	return nil
}

// S-D3-06: Oversized header field exceeding server's max_header_field_size.
func caseOversizedRequestHeader(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ping"},
		{Name: "x-oversized", Value: strings.Repeat("Z", 2048)},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	obs := h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.ObservedError = obs
	l1 := obs.GoawaySeen || obs.RstSeen || obs.ClosedClean || obs.ReadErr != ""
	obsCode := obs.GoawayCode
	if obsCode == "" {
		obsCode = obs.RstCode
	}
	l2 := obsCode == "ENHANCE_YOUR_CALM"
	rep.L1OK = boolPtr(l1)
	rep.L2OK = boolPtr(l2)
	rep.ExpectedCode = "ENHANCE_YOUR_CALM"
	rep.ObservedCode = obsCode
	rep.OK = l1
	rep.Detail = fmt.Sprintf("l1=%v l2=%v goaway=%v(%s) rst=%v(%s)", l1, l2, obs.GoawaySeen, obs.GoawayCode, obs.RstSeen, obs.RstCode)
	return nil
}

// S-D4-01: GET /1xx?info=103&final=200.
func caseServer1xx(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/1xx?info=103&final=200"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	hasLink := false
	if len(resp.infoHeaders) > 0 {
		for _, h := range resp.infoHeaders[0] {
			if h.Name == "link" && strings.Contains(h.Value, "preload") {
				hasLink = true
			}
		}
	}
	rep.OK = len(resp.infoStatuses) == 1 && resp.infoStatuses[0] == "103" && hasLink && resp.status == "200" && resp.body.String() == "after-1xx"
	rep.Detail = fmt.Sprintf("info=%v link=%v final=%s body=%q", resp.infoStatuses, hasLink, resp.status, resp.body.String())
	return nil
}

// S-D4-02: POST /trailers with request body + request trailers -> verify response trailers.
func caseServerTrailersWithBody(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/trailers?body_size=32"},
		{Name: "trailer", Value: "x-client-digest"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: false})
	reqBody := []byte("trailer-test-body-payload")
	_ = fr.WriteData(1, false, reqBody)
	trBlk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: "x-client-digest", Value: "abc123"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: trBlk, EndHeaders: true, EndStream: true})

	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	trMap := make(map[string]string)
	for _, h := range resp.trailers {
		trMap[h.Name] = h.Value
	}
	ok := resp.status == "200" &&
		resp.body.Len() == 32 &&
		trMap["x-trailer-ok"] == "1" &&
		trMap["x-req-sha256"] == h2util.Sha256Hex(reqBody) &&
		strings.Contains(trMap["x-req-trailer-echo"], "x-client-digest=abc123")
	rep.OK = ok
	rep.Detail = fmt.Sprintf("status=%s body=%d trailers=%v", resp.status, resp.body.Len(), trMap)
	return nil
}

// S-D4-03: GET /trailers?body_size=0 (trailers-only without DATA).
func caseServerTrailersOnly(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/trailers?body_size=0"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	trOK := false
	for _, h := range resp.trailers {
		if h.Name == "x-trailer-ok" && h.Value == "1" {
			trOK = true
		}
	}
	rep.OK = resp.status == "200" && resp.body.Len() == 0 && trOK
	rep.Detail = fmt.Sprintf("status=%s body=%d trailer_ok=%v", resp.status, resp.body.Len(), trOK)
	return nil
}

// S-D4-04: Classic CONNECT tunnel (only :method and :authority).
func caseServerClassicConnect(conn net.Conn, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":authority", Value: "tunnel.example.com:443"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: false})

	// Wait for 200 HEADERS first.
	status := ""
	for status == "" {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if hf, ok := f.(*http2.HeadersFrame); ok && hf.StreamID == 1 {
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, hf)
			if err != nil {
				return err
			}
			for _, h := range hdrs {
				if h.Name == ":status" {
					status = h.Value
				}
			}
		}
	}
	payload := h2util.DeterministicBytes(32768, 0x7777)
	for off := 0; off < len(payload); off += 8192 {
		end := min(len(payload), off+8192)
		_ = fr.WriteData(1, end == len(payload), payload[off:end])
	}
	var echoed bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if df, ok := f.(*http2.DataFrame); ok && df.StreamID == 1 {
			echoed.Write(df.Data())
			if len(df.Data()) > 0 {
				_ = fr.WriteWindowUpdate(0, uint32(len(df.Data())))
				_ = fr.WriteWindowUpdate(1, uint32(len(df.Data())))
			}
			if df.StreamEnded() {
				break
			}
		}
	}
	rep.OK = status == "200" && h2util.Sha256Hex(echoed.Bytes()) == h2util.Sha256Hex(payload)
	rep.Detail = fmt.Sprintf("connect_status=%s tunnel_bytes=%d/%d", status, echoed.Len(), len(payload))
	return nil
}

// S-D4-05: RFC 8441 Extended CONNECT (enabled vs disabled).
func caseServerExtConnect(conn net.Conn, useTLS, enabled bool, rep *ClientReport) error {
	fr, peerSettings, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	settingVal := peerSettings[http2.SettingID(0x8)]
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":protocol", Value: "websocket"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ext-connect"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: false})

	if !enabled {
		obs := h2util.WaitPeerError(conn, fr, 2*time.Second)
		rep.ObservedError = obs
		l1 := settingVal == 0 && (obs.RstSeen || obs.GoawaySeen || obs.ClosedClean)
		obsCode := obs.RstCode
		if obsCode == "" {
			obsCode = obs.GoawayCode
		}
		l2 := obsCode == "PROTOCOL_ERROR"
		rep.L1OK = boolPtr(l1)
		rep.L2OK = boolPtr(l2)
		rep.ExpectedCode = "PROTOCOL_ERROR"
		rep.ObservedCode = obsCode
		rep.OK = l1
		rep.Detail = fmt.Sprintf("setting=0x8:%d l1=%v rst=%v(%s) goaway=%v(%s)", settingVal, l1, obs.RstSeen, obs.RstCode, obs.GoawaySeen, obs.GoawayCode)
		return nil
	}

	// Enabled path: expect SETTINGS_ENABLE_CONNECT_PROTOCOL=1, 200 response, and tunnel echo.
	status := ""
	gotProtoHdr := ""
	for status == "" {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if hf, ok := f.(*http2.HeadersFrame); ok && hf.StreamID == 1 {
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, hf)
			if err != nil {
				return err
			}
			for _, h := range hdrs {
				if h.Name == ":status" {
					status = h.Value
				} else if h.Name == "x-connect-protocol" {
					gotProtoHdr = h.Value
				}
			}
		}
	}
	payload := []byte("websocket-frame-over-h2-extended-connect")
	_ = fr.WriteData(1, true, payload)
	var echoed bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if df, ok := f.(*http2.DataFrame); ok && df.StreamID == 1 {
			echoed.Write(df.Data())
			if df.StreamEnded() {
				break
			}
		}
	}
	rep.OK = settingVal == 1 && status == "200" && gotProtoHdr == "websocket" && bytes.Equal(echoed.Bytes(), payload)
	rep.Detail = fmt.Sprintf("setting=0x8:%d status=%s proto=%q echoed=%d", settingVal, status, gotProtoHdr, echoed.Len())
	return nil
}

// S-D5-01: Tiny client INITIAL_WINDOW_SIZE=128 receiving 64 KiB from server.
func caseTinyClientWindow(conn net.Conn, useTLS bool, rep *ClientReport) error {
	const initWin = 128
	fr, _, err := clientHandshake(conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: initWin})
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	const wantSize = 65536
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: fmt.Sprintf("/bytes?size=%d&chunk=4096", wantSize)},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})

	streamWin := initWin
	violated := false
	var body bytes.Buffer
	status := ""
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.HeadersFrame:
			if v.StreamID == 1 {
				hdrs, err := h2util.ReadHeaderBlock(fr, dec, v)
				if err != nil {
					return err
				}
				for _, h := range hdrs {
					if h.Name == ":status" {
						status = h.Value
					}
				}
			}
		case *http2.DataFrame:
			if v.StreamID == 1 {
				n := len(v.Data())
				streamWin -= n
				if streamWin < 0 {
					violated = true
				}
				body.Write(v.Data())
				if n > 0 {
					_ = fr.WriteWindowUpdate(0, uint32(n))
					_ = fr.WriteWindowUpdate(1, uint32(n))
					streamWin += n
				}
				if v.StreamEnded() {
					wantSha := h2util.Sha256Hex(h2util.DeterministicBytes(wantSize, 0))
					gotSha := h2util.Sha256Hex(body.Bytes())
					rep.OK = status == "200" && !violated && body.Len() == wantSize && gotSha == wantSha
					rep.Detail = fmt.Sprintf("tiny_win=128 bytes=%d/%d sha_match=%v violated=%v", body.Len(), wantSize, gotSha == wantSha, violated)
					return nil
				}
			}
		}
	}
}

// S-D5-02: Mid-response SETTINGS_INITIAL_WINDOW_SIZE shrinks server stream window negative, then recovers via WINDOW_UPDATE.
func caseServerNegativeWindowRecovery(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 8192})
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	const wantSize = 65536
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: fmt.Sprintf("/bytes?size=%d&chunk=2048", wantSize)},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})

	shrunk := false
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.HeadersFrame:
			if v.StreamID == 1 {
				_, _ = h2util.ReadHeaderBlock(fr, dec, v)
			}
		case *http2.DataFrame:
			if v.StreamID == 1 {
				n := len(v.Data())
				body.Write(v.Data())
				if !shrunk && body.Len() >= 2048 {
					shrunk = true
					_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
					time.Sleep(40 * time.Millisecond)
					_ = fr.WriteWindowUpdate(0, 65536)
					_ = fr.WriteWindowUpdate(1, 65536)
				} else if shrunk && n > 0 {
					_ = fr.WriteWindowUpdate(0, uint32(n))
					_ = fr.WriteWindowUpdate(1, uint32(n))
				}
				if v.StreamEnded() {
					wantSha := h2util.Sha256Hex(h2util.DeterministicBytes(wantSize, 0))
					gotSha := h2util.Sha256Hex(body.Bytes())
					rep.OK = shrunk && body.Len() == wantSize && gotSha == wantSha
					rep.Detail = fmt.Sprintf("neg_win_recovered=%v bytes=%d/%d sha_match=%v", shrunk, body.Len(), wantSize, gotSha == wantSha)
					return nil
				}
			}
		}
	}
}

// S-D5-03: POST /slow-read 256 KiB upload verifying server replenishes flow control window.
func caseServerSlowReadBackpressure(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, peerSettings, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/slow-read?chunk=8192&delay_ms=2"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: false})

	const total = 262144
	payload := h2util.DeterministicBytes(total, 0x55AA)
	wantSha := h2util.Sha256Hex(payload)
	streamWin := 65535
	if v, ok := peerSettings[http2.SettingInitialWindowSize]; ok {
		streamWin = int(v)
	}
	sent := 0
	for sent < total {
		for streamWin > 0 && sent < total {
			n := min(streamWin, min(8192, total-sent))
			isLast := sent+n == total
			if err := fr.WriteData(1, isLast, payload[sent:sent+n]); err != nil {
				return err
			}
			sent += n
			streamWin -= n
		}
		if sent < total {
			f, err := fr.ReadFrame()
			if err != nil {
				return err
			}
			if wu, ok := f.(*http2.WindowUpdateFrame); ok && wu.StreamID == 1 {
				streamWin += int(wu.Increment)
			}
		}
	}
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	ok := resp.status == "200" && strings.Contains(resp.body.String(), wantSha) && strings.Contains(resp.body.String(), fmt.Sprintf(`"bytes":%d`, total))
	rep.OK = ok
	rep.Detail = fmt.Sprintf("slow_read status=%s body=%s", resp.status, resp.body.String())
	return nil
}

// S-D6-02: 4 concurrent /delay streams; client sends RST_STREAM(CANCEL) on stream 1; 3 survivors complete.
func caseServerRstIsolation(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)

	sids := []uint32{1, 3, 5, 7}
	for _, sid := range sids {
		blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
			{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: schemeStr(useTLS)},
			{Name: ":authority", Value: "localhost"},
			{Name: ":path", Value: "/delay?ms=80"},
		})
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: blk, EndHeaders: true, EndStream: true})
	}
	time.Sleep(15 * time.Millisecond)
	_ = fr.WriteRSTStream(1, http2.ErrCodeCancel)

	done := make(map[uint32]string)
	for len(done) < 3 {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		switch v := f.(type) {
		case *http2.HeadersFrame:
			hdrs, err := h2util.ReadHeaderBlock(fr, dec, v)
			if err != nil {
				return err
			}
			for _, h := range hdrs {
				if h.Name == ":status" {
					done[v.StreamID] = h.Value
				}
			}
		case *http2.DataFrame:
			if v.StreamEnded() && done[v.StreamID] == "200" {
				// counted via headers
			}
		}
	}
	ok := done[3] == "200" && done[5] == "200" && done[7] == "200"
	rep.OK = ok
	rep.Detail = fmt.Sprintf("survivors=%v", done)
	return nil
}

// S-D6-03: Client sends PING and verifies exact 8-byte PING ACK.
func caseClientPing(conn net.Conn, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	want := [8]byte{'P', 'I', 'N', 'G', '0', '1', '2', '3'}
	if err := fr.WritePing(false, want); err != nil {
		return err
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if pf, ok := f.(*http2.PingFrame); ok && pf.IsAck() {
			rep.OK = pf.Data == want
			rep.Detail = fmt.Sprintf("ping_ack_match=%v", rep.OK)
			return nil
		}
	}
}

// S-D6-04-idle: Server configured with short idle_timeout retires connection gracefully with GOAWAY(NO_ERROR).
func caseServerIdleGoaway(conn net.Conn, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	obs := h2util.WaitPeerError(conn, fr, 3*time.Second)
	rep.ObservedError = obs
	rep.OK = obs.GoawaySeen && obs.GoawayCode == "NO_ERROR"
	rep.Detail = fmt.Sprintf("idle_goaway=%v(%s)", obs.GoawaySeen, obs.GoawayCode)
	return nil
}

// S-D7-03: Client sends PRIORITY_UPDATE (0x10) and unknown frame (0xfe) before normal GET /ping.
func caseServerUnknownFramesIgnored(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	_ = h2util.WriteRawFrame(conn, http2.FrameType(0x10), 0, 0, []byte{0, 0, 0, 1, 'u', '=', '1'})
	_ = h2util.WriteRawFrame(conn, http2.FrameType(0xfe), 0, 0, []byte("unknown-ext"))
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ping"},
	})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	resp, err := readStreamResponse(fr, dec, 1)
	if err != nil {
		return err
	}
	rep.OK = resp.status == "200" && resp.body.String() == "ok"
	rep.Detail = fmt.Sprintf("after_unknown status=%s body=%q", resp.status, resp.body.String())
	return nil
}

// S-D7-04: Client sends PUSH_PROMISE to server -> GOAWAY(PROTOCOL_ERROR).
func caseClientSendsPushPromise(conn net.Conn, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":path", Value: "/"}})
	_ = fr.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: blk, EndHeaders: true})
	obs := h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.ObservedError = obs
	l1 := obs.GoawaySeen || obs.ClosedClean || obs.ReadErr != ""
	l2 := obs.GoawaySeen && obs.GoawayCode == "PROTOCOL_ERROR"
	rep.L1OK = boolPtr(l1)
	rep.L2OK = boolPtr(l2)
	rep.ExpectedCode = "PROTOCOL_ERROR"
	rep.ObservedCode = obs.GoawayCode
	rep.OK = l1
	rep.Detail = fmt.Sprintf("l1=%v l2=%v goaway=%v(%s)", l1, l2, obs.GoawaySeen, obs.GoawayCode)
	return nil
}

// S-D7-05: Client interleaves PING between HEADERS (no END_HEADERS) and CONTINUATION -> GOAWAY(PROTOCOL_ERROR).
func caseClientInterleavedContinuation(conn net.Conn, useTLS bool, rep *ClientReport) error {
	fr, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ping"},
	})
	_ = h2util.WriteRawFrame(conn, http2.FrameHeaders, 0, 1, blk) // no END_HEADERS
	_ = fr.WritePing(false, [8]byte{9, 9, 9, 9, 9, 9, 9, 9})
	obs := h2util.WaitPeerError(conn, fr, 2*time.Second)
	rep.ObservedError = obs
	l1 := obs.GoawaySeen || obs.ClosedClean || obs.ReadErr != ""
	l2 := obs.GoawaySeen && obs.GoawayCode == "PROTOCOL_ERROR"
	rep.L1OK = boolPtr(l1)
	rep.L2OK = boolPtr(l2)
	rep.ExpectedCode = "PROTOCOL_ERROR"
	rep.ObservedCode = obs.GoawayCode
	rep.OK = l1
	rep.Detail = fmt.Sprintf("l1=%v l2=%v goaway=%v(%s)", l1, l2, obs.GoawaySeen, obs.GoawayCode)
	return nil
}

// S-D8-01: Client sends partial HEADERS frame then resets TCP; verify a fresh connection still works cleanly.
func caseClientAbruptReset(conn net.Conn, useTLS bool, target, caFile string, rep *ClientReport) error {
	_, _, err := clientHandshake(conn)
	if err != nil {
		return err
	}
	// Write a 9-byte frame header claiming 100 bytes of DATA, then send only 10 bytes and hard-close.
	var hdr [9]byte
	hdr[2] = 100
	hdr[3] = byte(http2.FrameData)
	hdr[8] = 1
	_, _ = conn.Write(hdr[:])
	_, _ = conn.Write([]byte("0123456789"))
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()

	// Verify server stays healthy on a subsequent connection.
	conn2, err := dialTarget(target, caFile, useTLS)
	if err != nil {
		return fmt.Errorf("follow-up dial failed: %w", err)
	}
	defer func() { _ = conn2.Close() }()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	fr2, _, err := clientHandshake(conn2)
	if err != nil {
		return err
	}
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	dec := hpack.NewDecoder(4096, nil)
	blk := h2util.EncodeHeaders(enc, &hbuf, []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: schemeStr(useTLS)},
		{Name: ":authority", Value: "localhost"},
		{Name: ":path", Value: "/ping"},
	})
	_ = fr2.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: blk, EndHeaders: true, EndStream: true})
	resp, err := readStreamResponse(fr2, dec, 1)
	if err != nil {
		return err
	}
	rep.OK = resp.status == "200" && resp.body.String() == "ok"
	rep.Detail = fmt.Sprintf("abrupt_reset_survived followup_status=%s", resp.status)
	return nil
}

func WriteJSON(w io.Writer, rep *ClientReport) error {
	enc := json.NewEncoder(w)
	return enc.Encode(rep)
}
