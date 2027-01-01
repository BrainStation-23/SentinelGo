package printers

import (
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// runCommand is a variable so tests can make the command fail.
var runCommand = shared.RunCommand

func getPrinters() []shared.Printer {
	var printers []shared.Printer
	seen := make(map[string]bool)

	if output, err := runCommand("lpstat", "-p"); err == nil {
		printers = append(printers, parseLpstat(output, seen)...)
	}

	if output, err := runCommand("system_profiler", "SPPrintersDataType"); err == nil {
		printers = append(printers, parseSystemProfilerPrinters(output, seen)...)
	}

	return printers
}

func parseSystemProfilerPrinters(output string, seen map[string]bool) []shared.Printer {
	var printers []shared.Printer
	var currentPrinter string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Name:") {
			currentPrinter = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Type:") && currentPrinter != "" && !seen[currentPrinter] {
			printingType := strings.TrimSpace(strings.TrimPrefix(line, "Type:"))
			if printingType == "" {
				printingType = "Colorful"
			}
			printers = append(printers, newPrinter(currentPrinter, printingType, 0, 0))
			seen[currentPrinter] = true
			currentPrinter = ""
		}
	}
	return printers
}
