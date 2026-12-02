package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ====================================================================
//  MARKER SCANNER
// ====================================================================

// compiledMarker pairs a catalog entry with a compiled regex marker.
type compiledMarker struct {
	entry CatalogEntry
	re    *regexp.Regexp
	raw   string
}

// buildMarkers compiles every marker in the catalog once. Markers that
// fail to compile as regex are matched as literal substrings instead.
func buildMarkers() []compiledMarker {
	var out []compiledMarker
	for _, e := range catalog {
		for _, m := range e.Markers {
			re, err := regexp.Compile("(?i)" + m)
			if err != nil {
				re = nil
			}
			out = append(out, compiledMarker{entry: e, re: re, raw: m})
		}
	}
	return out
}

// scanReader reads a stream line by line and matches catalog markers,
// producing one finding per (entry, line) hit. Deduplicated per entry/line.
func scanReader(name string, r io.Reader) []Finding {
	markers := buildMarkers()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	var findings []Finding
	seen := map[string]bool{}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		text := sc.Text()
		low := strings.ToLower(text)
		for _, cm := range markers {
			hit := false
			if cm.re != nil {
				hit = cm.re.MatchString(text)
			} else {
				hit = strings.Contains(low, strings.ToLower(cm.raw))
			}
			if !hit {
				continue
			}
			key := cm.entry.ID + "#" + strconv.Itoa(lineNo)
			if seen[key] {
				continue
			}
			seen[key] = true
			ev := strings.TrimSpace(text)
			if len(ev) > 200 {
				ev = ev[:200] + "…"
			}
			findings = append(findings, Finding{
				RuleID:    cm.entry.ID,
				Title:     cm.entry.Name,
				Severity:  cm.entry.Severity,
				Score:     sevWeight[strings.ToLower(cm.entry.Severity)],
				Tactic:    cm.entry.Tactic,
				Technique: cm.entry.Technique,
				File:      name,
				Line:      lineNo,
				Evidence:  ev,
				Detail:    cm.entry.Summary,
				Detection: strings.Join(cm.entry.Detection, "; "),
				Refs:      cm.entry.Refs,
				Fprint:    fingerprint(cm.entry.ID, name, strconv.Itoa(lineNo)),
			})
		}
	}
	sortFindings(findings)
	return findings
}

// scanFile opens a file and scans it.
func scanFile(path string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return scanReader(filepath.Base(path), f), nil
}

// ====================================================================
//  SHANNON ENTROPY (used by several analyzers)
// ====================================================================

// shannonEntropy returns bits/byte entropy of a buffer (0..8).
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	var h float64
	n := float64(len(b))
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / n
		h -= p * math.Log2(p)
	}
	return h
}

// entropyGrade labels an entropy value.
func entropyGrade(h float64) string {
	switch {
	case h >= 7.5:
		return "very-high (packed/encrypted)"
	case h >= 6.5:
		return "high (compressed/encoded)"
	case h >= 5.0:
		return "moderate"
	case h >= 3.0:
		return "low"
	default:
		return "very-low (plain/structured)"
	}
}

// ====================================================================
//  COMMON DECODERS (deobfuscation helpers reused by tools)
// ====================================================================

// tryBase64 decodes a base64 token if it looks like one.
func tryBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s)%4 != 0 {
		// try standard anyway with padding tolerance
	}
	for _, dec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := dec.DecodeString(s); err == nil && len(b) > 0 && isMostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

// tryBase64UTF16 decodes PowerShell -EncodedCommand (UTF-16LE base64).
func tryBase64UTF16(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) < 2 {
		return "", false
	}
	// strip UTF-16LE: take every other byte
	var out []byte
	for i := 0; i+1 < len(b); i += 2 {
		if b[i+1] == 0 {
			out = append(out, b[i])
		}
	}
	if len(out) > 0 && isMostlyPrintable(out) {
		return string(out), true
	}
	return "", false
}

// isMostlyPrintable reports whether a buffer is mostly printable ASCII.
func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) > 0.85
}

// hexDecodeStr decodes a hex string if valid.
func hexDecodeStr(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "0x", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) == 0 || len(s)%2 != 0 {
		return "", false
	}
	b, err := hex.DecodeString(s)
	if err != nil || !isMostlyPrintable(b) {
		return "", false
	}
	return string(b), true
}

// rot13 applies the classic ROT13 substitution.
func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// xorBytes XORs a buffer with a repeating key (lab decode helper).
func xorBytes(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ key[i%len(key)]
	}
	return out
}
