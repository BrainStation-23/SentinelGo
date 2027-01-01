package services

import (
	"cmp"
	"log"
	"slices"
	"strings"
	"time"

	"sentinelgo/internal/models"
)

// platformServices collects systemd service units on Linux. It returns nil
// when the running units can't be listed: the unit files alone would show
// every service as stopped.
func (s *ServicesService) platformServices() []models.ServiceInfo {
	units := make(map[string]models.ServiceInfo)
	if !s.collectSystemdUnits(units) {
		return nil
	}
	s.mergeUnitFiles(units)
	addUnitDetails(units)

	now := time.Now().UTC().Format(time.RFC3339)
	svcs := make([]models.ServiceInfo, 0, len(units))
	for _, svc := range units {
		if svc.FirstSeenAt == "" {
			svc.FirstSeenAt = now
		}
		if svc.UpdatedAt == "" {
			svc.UpdatedAt = now
		}
		svcs = append(svcs, svc)
	}
	// In a fixed order, so an unchanged list hashes the same.
	slices.SortFunc(svcs, func(a, b models.ServiceInfo) int { return cmp.Compare(a.Name, b.Name) })
	return svcs
}

// noPager keeps systemctl from starting a pager.
const noPager = "--no-pager"

// collectSystemdUnits populates units from `systemctl list-units --type=service --all`.
// Returns false if the command fails entirely.
func (s *ServicesService) collectSystemdUnits(units map[string]models.ServiceInfo) bool {
	output, err := runCollectCmd("systemctl", "list-units", "--type=service", "--all", noPager, "--no-legend")
	if err != nil {
		log.Printf("services: systemctl list-units failed: %v", err)
		return false
	}
	parseSystemdUnits(output, units)
	return true
}

// mergeUnitFiles enriches units with start_type from `systemctl list-unit-files`.
func (s *ServicesService) mergeUnitFiles(units map[string]models.ServiceInfo) {
	output, err := runCollectCmd("systemctl", "list-unit-files", "--type=service", noPager, "--no-legend")
	if err != nil {
		log.Printf("services: systemctl list-unit-files failed: %v", err)
		return
	}
	startTypes := parseSystemdUnitFiles(output)

	// Add start_type to existing units and create entries for units not currently loaded.
	now := time.Now().UTC().Format(time.RFC3339)
	for name, startType := range startTypes {
		if svc, ok := units[name]; ok {
			svc.StartType = startType
			units[name] = svc
		} else {
			units[name] = models.ServiceInfo{
				Name:        name,
				DisplayName: name,
				Status:      "inactive",
				StartType:   startType,
				Source:      "systemd",
				FirstSeenAt: now,
				UpdatedAt:   now,
			}
		}
	}
}

// showBatch is how many units one `systemctl show` asks about.
const showBatch = 100

// systemdShowProps are the properties parseSystemdShow reads.
var systemdShowProps = []string{"Names", "LoadState", "MainPID", "User", "DynamicUser", "ExecStart"}

// isUnitTemplate reports whether name is a template ("getty@.service"), which
// can't be shown: it only runs as an instance.
func isUnitTemplate(name string) bool {
	return strings.HasSuffix(name, "@"+serviceUnitSuffix)
}

// addUnitDetails fills the executable, main PID and user of each unit (#733).
// A batch that fails keeps what it printed; the rest stay empty.
func addUnitDetails(units map[string]models.ServiceInfo) {
	names := make([]string, 0, len(units))
	for name := range units {
		if !isUnitTemplate(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	args := []string{"show", noPager}
	for _, p := range systemdShowProps {
		args = append(args, "-p", p)
	}
	args = append(args, "--")
	for batch := range slices.Chunk(names, showBatch) {
		output, err := runCollectCmd("systemctl", append(slices.Clone(args), batch...)...)
		if err != nil {
			log.Printf("services: systemctl show failed: %v", err)
		}
		details := parseSystemdShow(output)
		for _, name := range batch {
			if d, ok := details[name]; ok {
				svc := units[name]
				svc.ExecutablePath, svc.PID, svc.RunAs = d.executable, d.pid, d.user
				units[name] = svc
			}
		}
	}
}
