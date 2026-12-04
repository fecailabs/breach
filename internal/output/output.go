package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/fecailabs/breach/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, item := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(item.Class), item.URL)
		line := fmt.Sprintf("    param %s (%s)", item.Param, item.Where)
		if item.Engine != "" {
			line += " engine " + item.Engine
		}
		fmt.Fprintln(w.target, line)
		fmt.Fprintf(w.target, "    payload %s\n", item.Payload)
		fmt.Fprintf(w.target, "    %s\n", item.Detail)
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag(class string) string {
	label := "TEMPLATE"
	if class == "command injection" {
		label = "COMMAND"
	}
	if !w.color {
		return "[" + label + "]"
	}
	return "\x1b[33m[" + label + "]\x1b[0m"
}
