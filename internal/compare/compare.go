package compare

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"

	"blackbox/internal/output"
)

type phaseDiff struct {
	Name      string
	BeforeMS  int64
	AfterMS   int64
	DeltaMS   int64
	ChangePct float64
}

// CompareFiles loads two JSON reports from disk and renders a before/after comparison table.
func CompareFiles(w io.Writer, beforeFile, afterFile string) error {
	if w == nil {
		w = os.Stdout
	}

	beforeBytes, err := os.ReadFile(beforeFile)
	if err != nil {
		return fmt.Errorf("failed reading before file %s: %w", beforeFile, err)
	}

	afterBytes, err := os.ReadFile(afterFile)
	if err != nil {
		return fmt.Errorf("failed reading after file %s: %w", afterFile, err)
	}

	beforeReport, err := parseReport(beforeBytes)
	if err != nil {
		return fmt.Errorf("failed parsing before report %s: %w", beforeFile, err)
	}

	afterReport, err := parseReport(afterBytes)
	if err != nil {
		return fmt.Errorf("failed parsing after report %s: %w", afterFile, err)
	}

	phases := []phaseDiff{
		createDiff("DNS", beforeReport.TimingsMS.DNS, afterReport.TimingsMS.DNS),
		createDiff("TCP", beforeReport.TimingsMS.TCP, afterReport.TimingsMS.TCP),
		createDiff("TLS", beforeReport.TimingsMS.TLS, afterReport.TimingsMS.TLS),
		createDiff("TTFB", beforeReport.TimingsMS.TTFB, afterReport.TimingsMS.TTFB),
		createDiff("Download", beforeReport.TimingsMS.Download, afterReport.TimingsMS.Download),
		createDiff("Total", beforeReport.TimingsMS.Total, afterReport.TimingsMS.Total),
	}

	fmt.Fprintf(w, "BLACKBOX COMPARE\n")
	fmt.Fprintf(w, "                    BEFORE     AFTER      Delta\n")
	for _, p := range phases[:len(phases)-1] {
		fmt.Fprintf(w, "%-15s %8dms %8dms   %+7dms\n", p.Name, p.BeforeMS, p.AfterMS, p.DeltaMS)
	}
	totalDiff := phases[len(phases)-1]
	fmt.Fprintf(w, "------------------------------------------------\n")
	fmt.Fprintf(w, "%-15s %8dms %8dms   %+7dms\n", totalDiff.Name, totalDiff.BeforeMS, totalDiff.AfterMS, totalDiff.DeltaMS)

	// Overall faster / slower summary
	if totalDiff.BeforeMS > 0 {
		pct := float64(totalDiff.BeforeMS-totalDiff.AfterMS) / float64(totalDiff.BeforeMS) * 100.0
		if pct >= 0 {
			fmt.Fprintf(w, "Overall: %.1f%% faster\n", pct)
		} else {
			fmt.Fprintf(w, "Overall: %.1f%% slower\n", math.Abs(pct))
		}
	}

	// Identify biggest improvement or regression among individual phases (excluding Total)
	var bestImprovement *phaseDiff
	var worstRegression *phaseDiff

	for _, p := range phases[:len(phases)-1] {
		if p.BeforeMS > 0 {
			if p.DeltaMS < 0 { // Faster / improvement
				if bestImprovement == nil || p.ChangePct > bestImprovement.ChangePct {
					copyP := p
					bestImprovement = &copyP
				}
			} else if p.DeltaMS > 0 { // Slower / regression
				regPct := float64(p.DeltaMS) / float64(p.BeforeMS) * 100.0
				if worstRegression == nil || regPct > worstRegression.ChangePct {
					copyP := p
					copyP.ChangePct = regPct
					worstRegression = &copyP
				}
			}
		}
	}

	if bestImprovement != nil {
		fmt.Fprintf(w, "Biggest improvement: %s (down %.1f%%)\n", bestImprovement.Name, bestImprovement.ChangePct)
	} else if worstRegression != nil {
		fmt.Fprintf(w, "Biggest regression: %s (up %.1f%%)\n", worstRegression.Name, worstRegression.ChangePct)
	}

	return nil
}

func createDiff(name string, before, after int64) phaseDiff {
	delta := after - before
	var changePct float64
	if before > 0 {
		changePct = float64(before-after) / float64(before) * 100.0
	}
	return phaseDiff{
		Name:      name,
		BeforeMS:  before,
		AfterMS:   after,
		DeltaMS:   delta,
		ChangePct: changePct,
	}
}

func parseReport(data []byte) (*output.JSONReport, error) {
	// Try parsing single report
	var single output.JSONReport
	if err := json.Unmarshal(data, &single); err == nil && single.Target != "" {
		return &single, nil
	}

	// Try parsing array
	var list []output.JSONReport
	if err := json.Unmarshal(data, &list); err == nil && len(list) > 0 {
		return &list[0], nil
	}

	return nil, fmt.Errorf("invalid JSON report structure")
}
