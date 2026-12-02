package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ====================================================================
//  SELF-TEST — verifies the catalog, scanner, search and exporters.
// ====================================================================

func runSelfTest() int {
	banner()
	fmt.Println("  " + col("⬡  Self-Test — "+APPNAME+" engine", B+CY))
	rule()
	fmt.Println()
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// catalog integrity.
	check("catalog is non-empty", len(catalog) > 0)
	idset := map[string]bool{}
	fieldsOK, dup := true, false
	for _, e := range catalog {
		if e.ID == "" || e.Name == "" || e.Category == "" || e.Technique == "" {
			fieldsOK = false
		}
		if idset[e.ID] {
			dup = true
		}
		idset[e.ID] = true
	}
	check("every entry has ID/Name/Category/Technique", fieldsOK)
	check("catalog IDs are unique", !dup)

	// fingerprint.
	check("fingerprint is deterministic", fingerprint("a", "b") == fingerprint("a", "b"))
	check("fingerprint differs on input", fingerprint("a", "b") != fingerprint("a", "c"))
	check("fingerprint is 16 hex chars", len(fingerprint("x")) == 16)

	// severity weights are strictly ordered.
	check("sevWeight ordered crit>high>med>low>info",
		sevWeight["critical"] > sevWeight["high"] &&
			sevWeight["high"] > sevWeight["medium"] &&
			sevWeight["medium"] > sevWeight["low"] &&
			sevWeight["low"] > sevWeight["info"])

	// search.
	check("searchCatalog(\"\") = nil", searchCatalog("") == nil)
	check("searchCatalog(\"smb\") finds entries", len(searchCatalog("smb")) > 0)
	check("searchCatalog(\"zzzznomatch\") = empty", len(searchCatalog("zzzznomatch")) == 0)
	check("filterByCategory(Lateral) non-empty", len(filterByCategory("Lateral")) > 0)

	// scanner: feed a synthetic log carrying known markers.
	sample := "2024-01-01 host$ psexec \\\\TARGET cmd.exe\nInvoke-WmiMethod -Class Win32_Process -Name Create\nnothing here\n"
	fs := scanReader("selftest.log", strings.NewReader(sample))
	check("scanReader detects marker lines", len(fs) >= 1)
	markedSMB := false
	for _, f := range fs {
		if strings.Contains(strings.ToLower(f.Technique), "t1021") || strings.Contains(strings.ToLower(f.RuleID), "smb") {
			markedSMB = true
		}
	}
	check("scanner maps a PsExec line to an SMB/T1021 finding", markedSMB)

	// exporters: every format renders, JSON is valid.
	rep := buildReport("selftest", "selftest.log", fs)
	for _, fmtName := range []string{"txt", "md", "json", "csv", "sarif"} {
		out := renderReport(rep, fmtName)
		check("renderReport("+fmtName+") produces output", len(strings.TrimSpace(out)) > 0)
	}
	var js interface{}
	check("JSON export is valid JSON", json.Unmarshal([]byte(renderReport(rep, "json")), &js) == nil)
	var sarif map[string]interface{}
	check("SARIF export is valid JSON", json.Unmarshal([]byte(renderReport(rep, "sarif")), &sarif) == nil)

	// sigma + coverage.
	check("generateSigma produces rules", len(strings.TrimSpace(generateSigma())) > 0)
	check("attackCoverageText produces a matrix", len(strings.TrimSpace(attackCoverageText())) > 0)

	// helpers.
	check("stripANSI removes colour", stripANSI(col("hi", CY)) == "hi")
	check("visw counts runes", visw("abc") == 3)

	// v1.1: DOT export.
	dot := lateralMapDOT(demoLateralMap())
	check("DOT export is a digraph", strings.HasPrefix(dot, "digraph lateral {") && strings.Contains(dot, "->"))

	// v1.1: diff by fingerprint.
	a := []Finding{{Fprint: "x", Title: "A"}, {Fprint: "y", Title: "B"}}
	b := []Finding{{Fprint: "y", Title: "B"}, {Fprint: "z", Title: "C"}}
	added, resolved := diffFindings(a, b)
	check("diffFindings detects 1 new (z)", len(added) == 1 && added[0].Fprint == "z")
	check("diffFindings detects 1 resolved (x)", len(resolved) == 1 && resolved[0].Fprint == "x")

	// v1.1: baseline suppression.
	base := map[string]bool{"y": true}
	kept := applyBaseline(b, base)
	check("applyBaseline removes suppressed fingerprints", len(kept) == 1 && kept[0].Fprint == "z")
	check("applyBaseline with empty set is a no-op", len(applyBaseline(b, nil)) == len(b))

	// v1.1: severity gate.
	gateFs := []Finding{{Severity: "low"}, {Severity: "high"}}
	check("maxSeverity picks the highest rank", maxSeverity(gateFs) == sevRank["high"])
	check("maxSeverity of empty = 0", maxSeverity(nil) == 0)

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
