package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/cyberdarwan/pqc-chaos/internal/probe"
)

// JSONReport is the machine-readable output schema for pqc-chaos --json.
type JSONReport struct {
	SchemaVersion string         `json:"schema_version"`
	GeneratedAt   string         `json:"generated_at"`
	Summary       Summary        `json:"summary"`
	Results       []probe.Result `json:"results"`
}

// WriteJSON encodes scan results and summary as pretty-printed JSON.
func WriteJSON(w io.Writer, results []probe.Result) error {
	if results == nil {
		results = []probe.Result{}
	}
	payload := JSONReport{
		SchemaVersion: "v1",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Summary:       ComputeSummary(results),
		Results:       results,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
