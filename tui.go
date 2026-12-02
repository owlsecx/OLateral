package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func init() {
	planReportFn = func() Report {
		entries := append([]CatalogEntry{}, catalog...)
		sort.SliceStable(entries, func(i, j int) bool {
			return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
		})
		return buildReport("plan", "catalog", entriesToFindings(entries))
	}
}

// planReportFn lets a tool supply a custom planner report for CLI --plan.
var planReportFn = defaultPlanReport

// planReport returns the planner report for the CLI --plan path.
func planReport() Report { return planReportFn() }

// defaultPlanReport ranks the catalog by severity into a plan report.
func defaultPlanReport() Report {
	entries := append([]CatalogEntry{}, catalog...)
	sort.SliceStable(entries, func(i, j int) bool {
		return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
	})
	return buildReport("plan", "catalog", entriesToFindings(entries))
}

// ====================================================================
//  DEMO SAMPLE + runDemo/runPlan dispatch
// ====================================================================

func runDemo() {
	genericDemo()
}

func runPlan() {
	genericPlan()
}

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

func interactiveBrowse() {
	for {
		sel := menu("CATALOG BROWSER", []string{"List all", "Search", "By category", "By platform", "Show entry by ID", "Back"})
		switch sel {
		case "1":
			clear()
			banner()
			printCatalogTable(catalog)
			pause()
		case "2":
			q := prompt("query")
			clear()
			banner()
			printCatalogTable(searchCatalog(q))
			pause()
		case "3":
			cats := categories()
			fmt.Println()
			for i, c := range cats {
				fmt.Printf("   %s %s\n", col(fmt.Sprintf("[%d]", i+1), CY+B), col(c, W))
			}
			idx := prompt("category #")
			if n, err := strconv.Atoi(idx); err == nil && n >= 1 && n <= len(cats) {
				clear()
				banner()
				printCatalogTable(filterByCategory(cats[n-1]))
				pause()
			}
		case "4":
			ps := platforms()
			fmt.Println()
			for i, p := range ps {
				fmt.Printf("   %s %s\n", col(fmt.Sprintf("[%d]", i+1), CY+B), col(p, W))
			}
			idx := prompt("platform #")
			if n, err := strconv.Atoi(idx); err == nil && n >= 1 && n <= len(ps) {
				clear()
				banner()
				printCatalogTable(filterByPlatform(ps[n-1]))
				pause()
			}
		case "5":
			id := prompt("entry ID")
			if e, ok := catalogByID(id); ok {
				clear()
				banner()
				showEntry(e)
			} else {
				errMsg("No entry with ID " + id)
			}
			pause()
		case "6", "0", "00", "":
			return
		}
	}
}

func interactiveScan() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  SCAN INPUT FOR CATALOG MARKERS", CY+B))
	line(64)
	p := prompt("path to file")
	if p == "" {
		warnMsg("No path given.")
		pause()
		return
	}
	fs, err := scanFile(p)
	if err != nil {
		errMsg("Open failed: " + err.Error())
		pause()
		return
	}
	rep := buildReport("scan", p, fs)
	fmt.Println()
	printFindings(rep)
	fmt.Println()
	if yn := prompt("export? (format or blank)"); yn != "" {
		out := prompt("output file (blank=stdout)")
		writeOut(renderReport(rep, yn), out)
		okMsg("Exported.")
	}
	pause()
}

func interactiveStats() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  CATALOG STATISTICS", CY+B))
	line(64)
	bySev := map[string]int{}
	byCat := map[string]int{}
	byPlat := map[string]int{}
	markerCount := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		byPlat[e.Platform]++
		markerCount += len(e.Markers)
	}
	info(fmt.Sprintf("Catalog entries : %d", len(catalog)))
	info(fmt.Sprintf("Scan markers    : %d", markerCount))
	info(fmt.Sprintf("Categories      : %d", len(byCat)))
	info(fmt.Sprintf("Platforms       : %d", len(byPlat)))
	fmt.Println()
	fmt.Println("  " + col("By severity:", CY+B))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			bar := strings.Repeat("█", bySev[s])
			fmt.Printf("    %-9s %s %d\n", s, col(bar, sevColor(s)), bySev[s])
		}
	}
	fmt.Println()
	fmt.Println("  " + col("By category:", CY+B))
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("    %-28s %d\n", c, byCat[c])
	}
}

func interactiveExport() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  EXPORT CATALOG / LAST REPORT", CY+B))
	line(64)
	rep := buildReport("catalog-dump", "catalog", catalogAsFindings())
	f := prompt("format txt|md|json|csv|sarif")
	if f == "" {
		f = "txt"
	}
	out := prompt("output file (blank=stdout)")
	if err := writeOut(renderReport(rep, f), out); err != nil {
		errMsg(err.Error())
	} else {
		okMsg("Export complete.")
	}
	pause()
}

func mainMenu() {
	for {
		items := []string{"Catalog browser", "Scan input file", "Run planner", "Catalog statistics", "Export", "Run demo", "ATT&CK coverage matrix", "Detection rules (Sigma)"}
		items = append(items, []string{"Map lateral movement", "MITRE technique index"}...)
		sel := menu("MAIN MENU — "+APPNAME, items)
		switch strings.ToLower(sel) {
		case "1":
			interactiveBrowse()
		case "2":
			interactiveScan()
		case "3":
			runPlan()
			pause()
		case "4":
			interactiveStats()
			pause()
		case "5":
			interactiveExport()
		case "6":
			runDemo()
			pause()
		case "7":
			attackCoverage()
			pause()
		case "8":
			menuSigma()
		case "9":
			menuScanSpecial()
		case "10":
			menuShowMitre()
		case "h", "help", "?":
			showHowto()
			pause()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye. Stay authorized.")
			return
		}
	}
}
