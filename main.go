// OLateral — Lateral-movement mapper (SMB/WMI/WinRM/SSH/PtH).
// Author: khaled.s.haddad   Website: owlsec.org   Language: Go (stdlib only)
// Map lateral techniques, reachability graph, requirement checklist.
// AUTHORIZED TESTING ONLY. MITRE ATT&CK TA0008 (Lateral Movement).
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OLateral"

const SUITE = "Owl Offensive Suite"

const TAGLINE = "Lateral-movement mapper — SMB/WMI/WinRM/SSH/PtH reachability & checklist"

const SUBLINE = "SMB · WMI · WinRM · RDP · SSH · DCOM · PtH/PtT · relay · ADCS · cloud"

const VERSION = "2.2.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

const PRIMARY_MITRE = "TA0008"

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + col("  "+APPNAME+" [flags]", W))
	fmt.Println()
	fmt.Println("  Run with no flags for the interactive TUI.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	flags := [][]string{
		{"-h, --help", "Show this help"},
		{"--version", "Print version and exit"},
		{"--howto", "Print the HOW TO USE screen (legal, steps, navigation)"},
		{"--demo", "Run a synthetic, self-contained demonstration"},
		{"--list", "List the full technique/binary catalog"},
		{"--search Q", "Search the catalog for Q"},
		{"--category C", "Filter catalog by category"},
		{"--platform P", "Filter catalog by platform"},
		{"--id ID", "Show a single catalog entry by ID"},
		{"--scan FILE", "Scan FILE for catalog markers -> findings"},
		{"--input FILE", "Alias for --scan"},
		{"--plan", "Run the tool's planner / graph / builder"},
		{"--sigma", "Generate Sigma-style detection rules from the catalog"},
		{"--coverage", "Print an ATT&CK tactic coverage matrix"},
		{"--stats", "Print catalog statistics"},
		{"--format F", "Output format: txt|md|json|csv|sarif (default txt)"},
		{"--output FILE", "Write output to FILE instead of stdout"},
		{"--dot", "Export the reachability map as a Graphviz .dot graph"},
		{"--baseline FILE", "Suppress findings whose fingerprint is in FILE (report or list)"},
		{"--diff OLD.json", "Diff this scan against a previous JSON report (exit 1 if new)"},
		{"--fail-on SEV", "Exit 3 if a scan finding is at/above SEV (critical|high|…)"},
		{"--no-color", "Disable ANSI colors"},
	}
	for _, f := range flags {
		fmt.Printf("    %s  %s\n", col(pad(f[0], 16), W), col(f[1], GY))
	}
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Println("    " + col(APPNAME+" --scan input.log --format sarif --output out.sarif", GY))
	fmt.Println("    " + col(APPNAME+" --scan input.log --fail-on high   # CI gate", GY))
	fmt.Println("    " + col(APPNAME+" --scan input.log --baseline known.json", GY))
	fmt.Println("    " + col(APPNAME+" --scan input.log --diff last-scan.json", GY))
	fmt.Println("    " + col(APPNAME+" --dot --output lateral.dot", GY))
	fmt.Println()
	fmt.Println("  " + col("Primary MITRE: ", DIM) + col(PRIMARY_MITRE, CY) + col("   Authorized testing only.", GY))
}

func main() {
	var (
		fHelp     = flag.Bool("help", false, "")
		fH        = flag.Bool("h", false, "")
		fVersion  = flag.Bool("version", false, "")
		fHowto    = flag.Bool("howto", false, "")
		fDemo     = flag.Bool("demo", false, "")
		fList     = flag.Bool("list", false, "")
		fStats    = flag.Bool("stats", false, "")
		fPlan     = flag.Bool("plan", false, "")
		fSigma    = flag.Bool("sigma", false, "")
		fCover    = flag.Bool("coverage", false, "")
		fSearch   = flag.String("search", "", "")
		fCat      = flag.String("category", "", "")
		fPlat     = flag.String("platform", "", "")
		fID       = flag.String("id", "", "")
		fScan     = flag.String("scan", "", "")
		fInput    = flag.String("input", "", "")
		fFormat   = flag.String("format", "txt", "")
		fOutput   = flag.String("output", "", "")
		fNoColor  = flag.Bool("no-color", false, "")
		fSelf     = flag.Bool("selftest", false, "")
		fDot      = flag.Bool("dot", false, "")
		fDiff     = flag.String("diff", "", "")
		fBaseline = flag.String("baseline", "", "")
		fFailOn   = flag.String("fail-on", "", "")
	)
	flag.Usage = usage
	flag.Parse()

	if *fNoColor {
		noColor = true
	}

	switch {
	case *fHelp || *fH:
		usage()
		return
	case *fVersion:
		fmt.Printf("%s %s — %s\n", APPNAME, VERSION, TAGLINE)
		fmt.Println("Author khaled.s.haddad | owlsec.org | Primary MITRE " + PRIMARY_MITRE)
		return
	case *fHowto:
		if noColor {
			fmt.Print(howtoText())
		} else {
			showHowto()
			fmt.Println()
		}
		return
	case *fDemo:
		runDemo()
		fmt.Println()
		return
	case *fSelf:
		os.Exit(runSelfTest())
	}

	scanTarget := *fScan
	if scanTarget == "" {
		scanTarget = *fInput
	}

	// CLI data operations that honor --format/--output
	if *fList {
		rep := buildReport("catalog", "catalog", catalogAsFindings())
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fStats {
		printCatalogStatsText()
		return
	}
	if *fSearch != "" {
		entries := searchCatalog(*fSearch)
		rep := buildReport("search:"+*fSearch, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fCat != "" {
		entries := filterByCategory(*fCat)
		rep := buildReport("category:"+*fCat, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fPlat != "" {
		entries := filterByPlatform(*fPlat)
		rep := buildReport("platform:"+*fPlat, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fID != "" {
		if e, ok := catalogByID(*fID); ok {
			rep := buildReport("entry:"+*fID, "catalog", entriesToFindings([]CatalogEntry{e}))
			writeOut(renderReport(rep, *fFormat), *fOutput)
		} else {
			fmt.Fprintln(os.Stderr, "no entry with ID "+*fID)
			os.Exit(1)
		}
		return
	}
	if *fDot {
		writeOut(lateralMapDOT(demoLateralMap()), *fOutput)
		return
	}
	if scanTarget != "" {
		fs, err := scanFile(scanTarget)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan error: "+err.Error())
			os.Exit(1)
		}
		// baseline suppression.
		if *fBaseline != "" {
			base, err := loadBaseline(*fBaseline)
			if err != nil {
				fmt.Fprintln(os.Stderr, "baseline error: "+err.Error())
				os.Exit(2)
			}
			before := len(fs)
			fs = applyBaseline(fs, base)
			fmt.Fprintf(os.Stderr, "baseline: suppressed %d of %d findings\n", before-len(fs), before)
		}
		// diff against a previous report.
		if *fDiff != "" {
			old, err := loadReport(*fDiff)
			if err != nil {
				fmt.Fprintln(os.Stderr, "diff error: "+err.Error())
				os.Exit(2)
			}
			added, resolved := diffFindings(old.Findings, fs)
			fmt.Printf("# scan diff vs %s\n", *fDiff)
			for _, f := range added {
				fmt.Printf("+ [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Title, f.Technique)
			}
			for _, f := range resolved {
				fmt.Printf("- [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Title, f.Technique)
			}
			fmt.Printf("# %d new, %d resolved\n", len(added), len(resolved))
			if len(added) > 0 {
				os.Exit(1)
			}
			return
		}
		rep := buildReport("scan", scanTarget, fs)
		writeOut(renderReport(rep, *fFormat), *fOutput)
		// severity gate.
		if *fFailOn != "" {
			if min, ok := sevRank[strings.ToLower(*fFailOn)]; ok && maxSeverity(fs) >= min {
				fmt.Fprintf(os.Stderr, "fail-on: a finding at or above %q severity was found\n", *fFailOn)
				os.Exit(3)
			}
		}
		return
	}
	if *fSigma {
		writeOut(generateSigma(), *fOutput)
		return
	}
	if *fCover {
		writeOut(attackCoverageText(), *fOutput)
		return
	}
	if *fPlan {
		rep := planReport()
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}

	// No flags -> interactive UI
	if noColor && !isatty() {
		// Non-interactive without flags: print help so piping is useful.
		usage()
		return
	}
	mainMenu()
}
