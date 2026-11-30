package agentuninstall

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// serviceStopTimeout is how long stopWindowsService waits for the agent to
// stop (its own shutdown is bounded well below this).
const serviceStopTimeout = 60 * time.Second

// stopWindowsService stops the SentinelGo service and waits until it has
// stopped, so its files can be deleted. A service already stopped is fine.
func stopWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	st, err := s.Control(svc.Stop)
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	deadline := time.Now().Add(serviceStopTimeout)
	for st.State != svc.Stopped {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not stop within %s", ServiceName, serviceStopTimeout)
		}
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

// deleteWindowsService deletes the SentinelGo service and the event log
// source `sentinelgo -install` registered.
func deleteWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return err
	}
	err = s.Delete()
	_ = s.Close()
	if err != nil {
		return err
	}
	_ = eventlog.Remove(ServiceName) // absent for some installs
	return nil
}
