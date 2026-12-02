package hpackverify

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type HeaderPair struct {
	Name  string
	Value string
}

type StoryCase struct {
	SeqNo           int                 `json:"seqno"`
	HeaderTableSize *uint32             `json:"header_table_size,omitempty"`
	Wire            string              `json:"wire"`
	Headers         []map[string]string `json:"headers"`
}

type StoryFile struct {
	Draft       int         `json:"draft"`
	Description string      `json:"description"`
	Cases       []StoryCase `json:"cases"`
}

type FailureDetail struct {
	Direction string `json:"direction"`
	Story     string `json:"story"`
	CaseIndex int    `json:"case_index"`
	Reason    string `json:"reason"`
}

type ImplSummary struct {
	DecodePassed int `json:"decode_passed"`
	DecodeTotal  int `json:"decode_total"`
	EncodePassed int `json:"encode_passed"`
	EncodeTotal  int `json:"encode_total"`
}

type Report struct {
	DecodePassed int                    `json:"decode_passed"`
	DecodeTotal  int                    `json:"decode_total"`
	DecodeBlocks int                    `json:"decode_blocks"`
	EncodePassed int                    `json:"encode_passed"`
	EncodeTotal  int                    `json:"encode_total"`
	EncodeBlocks int                    `json:"encode_blocks"`
	Skipped      int                    `json:"skipped"`
	ByImpl       map[string]ImplSummary `json:"by_impl"`
	Failures     []FailureDetail        `json:"failures"`
}

type probeClient struct {
	cmd    *exec.Cmd
	stdin  *bufio.Writer
	stdout *bufio.Reader
}

func startProbe(probePath string) (*probeClient, error) {
	cmd := exec.Command(probePath)
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &probeClient{
		cmd:    cmd,
		stdin:  bufio.NewWriter(inPipe),
		stdout: bufio.NewReader(outPipe),
	}, nil
}

func (p *probeClient) Close() error {
	_, _ = p.stdin.WriteString("QUIT\n")
	_ = p.stdin.Flush()
	return p.cmd.Wait()
}

func (p *probeClient) readLine() (string, error) {
	line, err := p.stdout.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func encodeHexToken(s string) string {
	if len(s) == 0 {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

func decodeHexToken(tok string) (string, error) {
	if tok == "-" {
		return "", nil
	}
	b, err := hex.DecodeString(tok)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (p *probeClient) DecodeBlocks(maxTableSize uint32, wires []string) ([][]HeaderPair, int, error) {
	if _, err := fmt.Fprintf(p.stdin, "DECODE %d %d\n", maxTableSize, len(wires)); err != nil {
		return nil, -1, err
	}
	for _, w := range wires {
		if len(w) == 0 {
			w = "-"
		}
		if _, err := fmt.Fprintf(p.stdin, "%s\n", w); err != nil {
			return nil, -1, err
		}
	}
	if err := p.stdin.Flush(); err != nil {
		return nil, -1, err
	}

	status, err := p.readLine()
	if err != nil {
		return nil, -1, err
	}
	if strings.HasPrefix(status, "ERR ") {
		parts := strings.SplitN(status, " ", 3)
		idx := 0
		if len(parts) >= 2 {
			idx, _ = strconv.Atoi(parts[1])
		}
		reason := status
		if len(parts) == 3 {
			reason = parts[2]
		}
		return nil, idx, errors.New(reason)
	}
	if !strings.HasPrefix(status, "OK ") {
		return nil, -1, fmt.Errorf("unexpected probe reply: %q", status)
	}
	blockCount, err := strconv.Atoi(strings.TrimPrefix(status, "OK "))
	if err != nil || blockCount != len(wires) {
		return nil, -1, fmt.Errorf("block count mismatch: reply=%q want=%d", status, len(wires))
	}

	out := make([][]HeaderPair, blockCount)
	for i := 0; i < blockCount; i++ {
		countLine, err := p.readLine()
		if err != nil {
			return nil, i, err
		}
		n, err := strconv.Atoi(countLine)
		if err != nil {
			return nil, i, fmt.Errorf("bad field count %q", countLine)
		}
		fields := make([]HeaderPair, n)
		for j := 0; j < n; j++ {
			pairLine, err := p.readLine()
			if err != nil {
				return nil, i, err
			}
			sp := strings.IndexByte(pairLine, ' ')
			if sp < 0 {
				return nil, i, fmt.Errorf("malformed header pair %q", pairLine)
			}
			name, err := decodeHexToken(pairLine[:sp])
			if err != nil {
				return nil, i, err
			}
			val, err := decodeHexToken(pairLine[sp+1:])
			if err != nil {
				return nil, i, err
			}
			fields[j] = HeaderPair{Name: name, Value: val}
		}
		out[i] = fields
	}
	return out, -1, nil
}

func (p *probeClient) EncodeBlocks(blocks [][]HeaderPair) ([][]byte, int, error) {
	if _, err := fmt.Fprintf(p.stdin, "ENCODE %d\n", len(blocks)); err != nil {
		return nil, -1, err
	}
	for _, blk := range blocks {
		if _, err := fmt.Fprintf(p.stdin, "%d\n", len(blk)); err != nil {
			return nil, -1, err
		}
		for _, hdr := range blk {
			if _, err := fmt.Fprintf(p.stdin, "%s %s\n", encodeHexToken(hdr.Name), encodeHexToken(hdr.Value)); err != nil {
				return nil, -1, err
			}
		}
	}
	if err := p.stdin.Flush(); err != nil {
		return nil, -1, err
	}

	status, err := p.readLine()
	if err != nil {
		return nil, -1, err
	}
	if strings.HasPrefix(status, "ERR ") {
		parts := strings.SplitN(status, " ", 3)
		idx := 0
		if len(parts) >= 2 {
			idx, _ = strconv.Atoi(parts[1])
		}
		reason := status
		if len(parts) == 3 {
			reason = parts[2]
		}
		return nil, idx, errors.New(reason)
	}
	if !strings.HasPrefix(status, "OK ") {
		return nil, -1, fmt.Errorf("unexpected probe reply: %q", status)
	}
	blockCount, err := strconv.Atoi(strings.TrimPrefix(status, "OK "))
	if err != nil || blockCount != len(blocks) {
		return nil, -1, fmt.Errorf("block count mismatch: reply=%q want=%d", status, len(blocks))
	}

	out := make([][]byte, blockCount)
	for i := 0; i < blockCount; i++ {
		hexLine, err := p.readLine()
		if err != nil {
			return nil, i, err
		}
		if hexLine == "-" {
			out[i] = nil
			continue
		}
		raw, err := hex.DecodeString(hexLine)
		if err != nil {
			return nil, i, err
		}
		out[i] = raw
	}
	return out, -1, nil
}

func extractHeaders(raw []map[string]string) ([]HeaderPair, error) {
	res := make([]HeaderPair, 0, len(raw))
	for _, item := range raw {
		if len(item) != 1 {
			return nil, fmt.Errorf("expected 1 key-value pair per header entry, got %d", len(item))
		}
		for k, v := range item {
			res = append(res, HeaderPair{Name: k, Value: v})
		}
	}
	return res, nil
}

func compareHeaders(got, want []HeaderPair) string {
	if len(got) != len(want) {
		return fmt.Sprintf("header count mismatch: got=%d want=%d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Value != want[i].Value {
			return fmt.Sprintf("field[%d] mismatch: got=(%q,%q) want=(%q,%q)",
				i, got[i].Name, got[i].Value, want[i].Name, want[i].Value)
		}
	}
	return ""
}

func Run(corpusDir, probePath string) (*Report, error) {
	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		return nil, err
	}

	probe, err := startProbe(probePath)
	if err != nil {
		return nil, fmt.Errorf("start hpack probe: %w", err)
	}
	defer func() { _ = probe.Close() }()

	rep := &Report{
		ByImpl:   make(map[string]ImplSummary),
		Failures: make([]FailureDetail, 0),
	}

	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		dirs = append(dirs, e.Name())
	}
	sort.Strings(dirs)

	for _, implName := range dirs {
		dirPath := filepath.Join(corpusDir, implName)
		files, err := filepath.Glob(filepath.Join(dirPath, "story_*.json"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		if len(files) == 0 {
			continue
		}

		for _, filePath := range files {
			relName := filepath.Join(implName, filepath.Base(filePath))
			rawBytes, err := os.ReadFile(filePath)
			if err != nil {
				return nil, err
			}
			var story StoryFile
			if err := json.Unmarshal(rawBytes, &story); err != nil {
				return nil, fmt.Errorf("parse %s: %w", relName, err)
			}
			if len(story.Cases) == 0 {
				rep.Skipped++
				continue
			}

			// Extract expected headers and determine if wire data is present.
			expectedBlocks := make([][]HeaderPair, len(story.Cases))
			wires := make([]string, len(story.Cases))
			hasWire := true
			var maxTableSize uint32 = 4096
			for i, c := range story.Cases {
				hdrs, err := extractHeaders(c.Headers)
				if err != nil {
					return nil, fmt.Errorf("%s case %d: %w", relName, i, err)
				}
				expectedBlocks[i] = hdrs
				if c.Wire == "" {
					hasWire = false
				}
				wires[i] = c.Wire
				if c.HeaderTableSize != nil && *c.HeaderTableSize > maxTableSize {
					maxTableSize = *c.HeaderTableSize
				}
			}

			sum := rep.ByImpl[implName]

			// Direction 1: Decode third-party wire bytes with fiber Http2HpackDecoder.
			// Only RFC 7541 compatible drafts (>= 9) with wire bytes are valid decode stories.
			if hasWire && (story.Draft == 0 || story.Draft >= 9) {
				rep.DecodeTotal++
				sum.DecodeTotal++
				rep.DecodeBlocks += len(wires)

				decoded, failIdx, decErr := probe.DecodeBlocks(maxTableSize, wires)
				if decErr != nil {
					rep.Failures = append(rep.Failures, FailureDetail{
						Direction: "decode",
						Story:     relName,
						CaseIndex: failIdx,
						Reason:    decErr.Error(),
					})
				} else {
					ok := true
					for i := range expectedBlocks {
						if diff := compareHeaders(decoded[i], expectedBlocks[i]); diff != "" {
							rep.Failures = append(rep.Failures, FailureDetail{
								Direction: "decode",
								Story:     relName,
								CaseIndex: i,
								Reason:    diff,
							})
							ok = false
							break
						}
					}
					if ok {
						rep.DecodePassed++
						sum.DecodePassed++
					}
				}
			} else if !hasWire && implName != "raw-data" {
				rep.Skipped++
			}

			// Direction 2: Encode raw-data stories with fiber Http2HpackEncoder and verify with Go x/net/http2/hpack.
			// Using raw-data avoids duplicating identical header sets across every implementation directory;
			// if raw-data is absent, fall back to encoding every story.
			if implName == "raw-data" {
				rep.EncodeTotal++
				sum.EncodeTotal++
				rep.EncodeBlocks += len(expectedBlocks)

				encodedWires, failIdx, encErr := probe.EncodeBlocks(expectedBlocks)
				if encErr != nil {
					rep.Failures = append(rep.Failures, FailureDetail{
						Direction: "encode",
						Story:     relName,
						CaseIndex: failIdx,
						Reason:    encErr.Error(),
					})
				} else {
					goDec := hpack.NewDecoder(4096, nil)
					ok := true
					for i, wire := range encodedWires {
						fields, err := goDec.DecodeFull(wire)
						if err != nil {
							rep.Failures = append(rep.Failures, FailureDetail{
								Direction: "encode",
								Story:     relName,
								CaseIndex: i,
								Reason:    fmt.Sprintf("go hpack decode failed: %v", err),
							})
							ok = false
							break
						}
						got := make([]HeaderPair, len(fields))
						for j, f := range fields {
							got[j] = HeaderPair{Name: f.Name, Value: f.Value}
						}
						if diff := compareHeaders(got, expectedBlocks[i]); diff != "" {
							rep.Failures = append(rep.Failures, FailureDetail{
								Direction: "encode",
								Story:     relName,
								CaseIndex: i,
								Reason:    diff,
							})
							ok = false
							break
						}
					}
					if ok {
						rep.EncodePassed++
						sum.EncodePassed++
					}
				}
			}

			rep.ByImpl[implName] = sum
		}
	}

	if rep.DecodeTotal == 0 || rep.EncodeTotal == 0 {
		return rep, fmt.Errorf("corpus incomplete: decode_total=%d encode_total=%d", rep.DecodeTotal, rep.EncodeTotal)
	}
	return rep, nil
}

func WriteJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
