package services

import (
	"strings"
	"testing"

	"sentinelgo/internal/models"
)

const (
	listUnitsOut = "sshd.service loaded active running OpenSSH server\n" +
		"backup.service loaded inactive dead Backup\n"
	listUnitFilesOut = "sshd.service enabled enabled\nbackup.service disabled enabled\ngetty@.service enabled enabled\n"
)

func serviceByName(t *testing.T, name string) models.ServiceInfo {
	t.Helper()
	for _, s := range NewServicesService().GetServiceList() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("%s not listed", name)
	return models.ServiceInfo{}
}

func TestPlatformServices_UnitDetails(t *testing.T) {
	stubCollectCmd(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "list-units"):
			return listUnitsOut, nil
		case strings.Contains(cmd, "list-unit-files"):
			return listUnitFilesOut, nil
		case strings.HasSuffix(cmd, "-- backup.service sshd.service"): // no template
			return "Names=backup.service\nLoadState=loaded\nMainPID=0\nUser=backup\nExecStart={ path=/usr/bin/backup ; argv[]=/usr/bin/backup ; }\n\n" +
				"Names=sshd.service\nLoadState=loaded\nMainPID=812\nUser=\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; }\n", nil
		}
		t.Errorf("unexpected command %q", cmd)
		return "", errCmd
	})
	if s := serviceByName(t, "sshd.service"); s.ExecutablePath != "/usr/sbin/sshd" || s.PID != 812 || s.RunAs != "root" {
		t.Errorf("sshd = %+v", s)
	}
	if s := serviceByName(t, "backup.service"); s.ExecutablePath != "/usr/bin/backup" || s.PID != 0 || s.RunAs != "backup" {
		t.Errorf("backup = %+v", s)
	}
}

// Without `systemctl show` the services are still listed, with the details
// left empty rather than guessed (#734).
func TestPlatformServices_ShowFails(t *testing.T) {
	stubCollectCmd(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "list-units") {
			return listUnitsOut, nil
		}
		return "", errCmd
	})
	s := serviceByName(t, "sshd.service")
	if s.Status != "running" || s.StartType != "" || s.ExecutablePath != "" || s.PID != 0 || s.RunAs != "" {
		t.Errorf("sshd = %+v, want only what list-units said", s)
	}
}
