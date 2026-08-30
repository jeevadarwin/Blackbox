package analyzer

import (
	"time"

	"blackbox/internal/model"
)

// DurationToMS converts a time.Duration to milliseconds (rounding or int64 conversion).
func DurationToMS(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

// ComputeTimings translates T0-T8 timestamps into model.TimingsMS integer millisecond values.
func ComputeTimings(raw model.Timing) model.TimingsMS {
	return model.TimingsMS{
		DNS:      DurationToMS(raw.DNS()),
		TCP:      DurationToMS(raw.TCP()),
		TLS:      DurationToMS(raw.TLS()),
		TTFB:     DurationToMS(raw.TTFB()),
		Download: DurationToMS(raw.Download()),
		Total:    DurationToMS(raw.Total()),
	}
}
