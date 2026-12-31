package gpu

import (
	"regexp"
	"strings"
)

// Windows GPU classification. No OS suffix so it is tested everywhere;
// gpu_windows.go calls it.

// windowsGPUArchitecture returns "Discrete" or "Integrated". An AMD GPU
// named like the one inside a processor is integrated. Otherwise WMI's
// VideoMemoryType decides (3=VRAM/discrete, 4=DRAM/integrated), then the
// manufacturer when that is absent or ambiguous (1=Other, 2=Unknown).
func windowsGPUArchitecture(vmt int, manufacturer, name string) string {
	mLow := strings.ToLower(manufacturer)
	amd := strings.Contains(mLow, "amd") || strings.HasPrefix(mLow, "ati ") || strings.Contains(mLow, "advanced micro")
	if amd && isAMDIntegrated(name) {
		return "Integrated"
	}
	switch vmt {
	case 3:
		return "Discrete"
	case 4:
		return "Integrated"
	}
	switch {
	case strings.Contains(mLow, "intel"), strings.Contains(mLow, "apple"):
		return "Integrated"
	case strings.Contains(mLow, "nvidia"), amd:
		return "Discrete"
	}
	return "Unknown"
}

var (
	trademarks = strings.NewReplacer("(tm)", "", "(r)", "", "\u2122", "", "\u00ae", "")
	// amdAPUModel matches the numbered GPUs of Ryzen processors: 610M, 680M,
	// 780M, 890M, 8060S. Discrete mobile cards are "RX 7600M" and the older
	// "HD 7670M" and "R5 M330".
	amdAPUModel = regexp.MustCompile(`^(amd )?radeon ([678]\d0m|80\d0s)\b`)
)

// isAMDIntegrated reports whether name is that of a GPU inside an AMD
// processor. Those are named "... Graphics" ("AMD Radeon(TM) Graphics",
// "AMD Radeon(TM) Vega 8 Graphics", "AMD Radeon 780M Graphics"), or by a
// number only such GPUs have. Discrete cards are named by their model ("AMD
// Radeon RX 6600 XT"); "Vega M" and "Pro W" are discrete ones that may still
// end in Graphics.
func isAMDIntegrated(name string) bool {
	n := strings.Join(strings.Fields(trademarks.Replace(strings.ToLower(name))), " ")
	if !strings.Contains(n, "radeon") || strings.Contains(n, "vega m ") || strings.Contains(n, "pro w") {
		return false
	}
	return strings.HasSuffix(n, " graphics") || amdAPUModel.MatchString(n)
}
