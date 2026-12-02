package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// loadReport reads a previously exported JSON report.
func loadReport(path string) (Report, error) {
	var r Report
	raw, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(raw, &r)
	return r, err
}

// diffFindings compares two finding sets by fingerprint.
func diffFindings(oldF, newF []Finding) (added, resolved []Finding) {
	oldSet := map[string]bool{}
	for _, f := range oldF {
		oldSet[f.Fprint] = true
	}
	newSet := map[string]bool{}
	for _, f := range newF {
		newSet[f.Fprint] = true
		if !oldSet[f.Fprint] {
			added = append(added, f)
		}
	}
	for _, f := range oldF {
		if !newSet[f.Fprint] {
			resolved = append(resolved, f)
		}
	}
	return
}

// loadBaseline reads fingerprints to suppress: a JSON report, or a plain text
// file of one fingerprint per line (# comments allowed).
func loadBaseline(path string) (map[string]bool, error) {
	set := map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if r, err := func() (Report, error) { var r Report; e := json.Unmarshal(raw, &r); return r, e }(); err == nil && len(r.Findings) > 0 {
		for _, f := range r.Findings {
			set[f.Fprint] = true
		}
		return set, nil
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		set[s] = true
	}
	return set, nil
}

// applyBaseline drops findings whose fingerprint is in the suppression set.
func applyBaseline(fs []Finding, base map[string]bool) []Finding {
	if len(base) == 0 {
		return fs
	}
	var out []Finding
	for _, f := range fs {
		if !base[f.Fprint] {
			out = append(out, f)
		}
	}
	return out
}

// ====================================================================
//  IOC EXTRACTOR + TIMELINE + FINDING MERGE UTILITIES
// ====================================================================

// extractIOCs pulls IPv4, URLs, emails, and Windows paths from text.
func extractIOCs(text string) (ips, urls, emails, paths []string) {
	ipRe := regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b`)
	urlRe := regexp.MustCompile(`https?://[^\s"'<>]{4,}`)
	emRe := regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	pathRe := regexp.MustCompile(`(?i)(?:[A-Za-z]:\\|\\\\|/var/|/tmp/|/etc/|/home/|/usr/)[^\s"'<>]{2,}`)
	seen := map[string]bool{}
	add := func(list *[]string, v string) {
		if seen[v] {
			return
		}
		seen[v] = true
		*list = append(*list, v)
	}
	for _, m := range ipRe.FindAllString(text, 50) {
		add(&ips, m)
	}
	for _, m := range urlRe.FindAllString(text, 50) {
		add(&urls, trunc(m, 160))
	}
	for _, m := range emRe.FindAllString(text, 50) {
		add(&emails, m)
	}
	for _, m := range pathRe.FindAllString(text, 50) {
		add(&paths, trunc(m, 120))
	}
	return
}

// iocsToFindings converts extracted IOCs into Finding records.
func iocsToFindings(src string, ips, urls, emails, paths []string) []Finding {
	var fs []Finding
	for _, v := range ips {
		fs = append(fs, Finding{RuleID: "IOC-IP", Title: "IPv4 address", Severity: "info",
			Score: 1, Tactic: "Discovery", Technique: "T1016", File: src, Evidence: v,
			Detail: "Extracted IPv4 indicator.", Fprint: fingerprint("ip", v)})
	}
	for _, v := range urls {
		fs = append(fs, Finding{RuleID: "IOC-URL", Title: "URL", Severity: "info",
			Score: 1, Tactic: "Command and Control", Technique: "T1071", File: src, Evidence: v,
			Detail: "Extracted URL indicator.", Fprint: fingerprint("url", v)})
	}
	for _, v := range emails {
		fs = append(fs, Finding{RuleID: "IOC-EMAIL", Title: "Email address", Severity: "info",
			Score: 1, Tactic: "Initial Access", Technique: "T1566", File: src, Evidence: v,
			Detail: "Extracted email indicator.", Fprint: fingerprint("em", v)})
	}
	for _, v := range paths {
		fs = append(fs, Finding{RuleID: "IOC-PATH", Title: "Filesystem path", Severity: "info",
			Score: 1, Tactic: "Discovery", Technique: "T1083", File: src, Evidence: v,
			Detail: "Extracted path indicator.", Fprint: fingerprint("path", v)})
	}
	return fs
}

// mergeFindings concatenates and de-duplicates findings by fingerprint.
func mergeFindings(sets ...[]Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, set := range sets {
		for _, f := range set {
			key := f.Fprint
			if key == "" {
				key = fingerprint(f.RuleID, f.Title, f.Evidence, strconv.Itoa(f.Line))
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, f)
		}
	}
	sortFindings(out)
	return out
}

// timelineEvent is a simple ordered event for planner/report timelines.
type timelineEvent struct {
	TS     string
	Phase  string
	Title  string
	Detail string
}

// buildTimeline renders a phase-ordered timeline from findings' tactics.
func buildTimeline(fs []Finding) []timelineEvent {
	phaseOf := map[string]string{
		"Initial Access": "1-Initial", "Execution": "2-Execution",
		"Persistence": "3-Persist", "Privilege Escalation": "4-PrivEsc",
		"Defense Evasion": "5-Evasion", "Credential Access": "6-Creds",
		"Discovery": "7-Discover", "Lateral Movement": "8-Lateral",
		"Collection": "9-Collect", "Command and Control": "A-C2",
		"Exfiltration": "B-Exfil", "Impact": "C-Impact",
	}
	var evs []timelineEvent
	for i, f := range fs {
		phase := phaseOf[f.Tactic]
		if phase == "" {
			phase = "Z-Other"
		}
		evs = append(evs, timelineEvent{
			TS: fmt.Sprintf("T+%03d", i+1), Phase: phase,
			Title: f.Title, Detail: trunc(f.Detail, 80),
		})
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Phase < evs[j].Phase })
	return evs
}

// printTimeline displays a timeline table in the TUI.
func printTimeline(evs []timelineEvent) {
	if len(evs) == 0 {
		warnMsg("No timeline events.")
		return
	}
	rows := [][]string{}
	for _, e := range evs {
		rows = append(rows, []string{e.TS, e.Phase, trunc(e.Title, 36), trunc(e.Detail, 40)})
	}
	table([]string{"TS", "PHASE", "EVENT", "DETAIL"}, rows)
}

// countMarkers returns total compiled markers across the catalog.
func countMarkers() int {
	n := 0
	for _, e := range catalog {
		n += len(e.Markers)
	}
	return n
}
