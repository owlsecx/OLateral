package main

import (
	"fmt"
	"strings"
)

// ====================================================================
//  HOW TO USE SCREEN  (mandatory — menu item + --howto flag)
// ====================================================================

type HowtoSection struct {
	Title string
	Lines []string
}

var howtoSections = []HowtoSection{
	{Title: "LEGAL & ETHICAL WARNING", Lines: []string{
		"OLateral is for AUTHORIZED security testing, detection engineering and education ONLY.",
		"Use it exclusively on systems, files and logs you own or are explicitly permitted",
		"in writing to assess. Unauthorized use of the techniques catalogued here may be a crime.",
		"This tool is an OFFLINE analyzer / planner / catalog: it does NOT launch live attacks",
		"against third-party systems. You are solely responsible for staying in scope.",
	}},
	{Title: "HOW TO USE", Lines: []string{
		"1. Browse the catalog for techniques, markers, detection and MITRE mapping.",
		"2. Collect authorized offline inputs (configs, logs, captures, dumps).",
		"3. Run: OLateral --scan input.txt --format sarif --output out.sarif",
		"4. Use 'Map lateral movement' for the tool-specific analyzer.",
		"5. Use 'MITRE technique index' to pivot by technique.",
		"6. Export findings as txt|md|json|csv|sarif; generate Sigma via --sigma.",
	}},
	{Title: "MENU OPTIONS", Lines: []string{
		"[1]  Catalog browser   — list/search/filter and view full entry cards.",
		"[2]  Scan input file   — regex marker scan into graded findings.",
		"[3]  Run planner       — tool-specific planner / graph / builder.",
		"[4]  Catalog statistics — severity/category/platform breakdown.",
		"[5]  Export            — dump catalog/last report in any of 5 formats.",
		"[6]  Run demo          — synthetic self-contained demonstration.",
		"[7]  ATT&CK coverage matrix — tactic/technique coverage view.",
		"[8]  Detection rules (Sigma) — generate Sigma-style rules.",
		"[9]  Map lateral movement — the tool-specific reachability analyzer.",
		"[10] MITRE technique index — pivot by technique ID.",
		"[H]  Help & Usage      — this screen.",
		"[0]  Exit.  CLI mirrors: --howto, --demo, --scan, --search, --plan, --sigma.",
	}},
	{Title: "REQUIREMENTS", Lines: []string{
		"- Offline analyzer/planner; Go stdlib only; no live attacks.",
		"- Authorized testing only; written permission required.",
		"- Inputs are text configs, logs, or synthetic lab samples.",
	}},
	{Title: "FEATURE / PROTOCOL NOTES", Lines: []string{
		"Builds a demo lateral reachability map with technique+requirement edges.",
		"Catalog covers SMB/WMI/WinRM/RDP/SSH/DCOM/PtH/PtT/relay/ADCS/cloud.",
		"Planning/analysis only — does not perform live lateral movement.",
	}},
	{Title: "v1.1 CLI WORKFLOW", Lines: []string{
		"--dot            export the reachability map as Graphviz (pipe to `dot -Tpng`).",
		"--baseline FILE  suppress known findings (a prior JSON report or a list of",
		"                 fingerprints, one per line) so only new issues surface.",
		"--diff OLD.json  compare this scan with a previous report; prints +new / -resolved",
		"                 and exits 1 when new findings appear.",
		"--fail-on SEV    CI gate: exit 3 if any finding is at/above SEV (critical|high|…).",
	}},
}

// showHowto renders the HOW TO USE screen.
func showHowto() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  HOW TO USE — "+APPNAME, CY+B))
	line(64)
	for _, s := range howtoSections {
		fmt.Println()
		fmt.Println("  " + col("▸ "+s.Title, CY+B))
		for _, ln := range s.Lines {
			if ln == "" {
				fmt.Println()
				continue
			}
			fmt.Println("    " + col(ln, W))
		}
	}
	line(64)
	fmt.Println("  " + col("Primary MITRE mapping: ", DIM) + col(PRIMARY_MITRE, CY))
	fmt.Println("  " + col("Authorized testing only — see LEGAL & ETHICAL WARNING above.", GY))
}

// howtoText returns the HOW TO USE content as plain text (for --howto).
func howtoText() string {
	var b strings.Builder
	b.WriteString("OWL " + APPNAME + " — HOW TO USE\n")
	b.WriteString(TAGLINE + "\n")
	b.WriteString(strings.Repeat("=", 72) + "\n")
	for _, s := range howtoSections {
		b.WriteString("\n## " + s.Title + "\n")
		for _, ln := range s.Lines {
			b.WriteString("  " + ln + "\n")
		}
	}
	b.WriteString("\nPrimary MITRE mapping: " + PRIMARY_MITRE + "\n")
	return b.String()
}
