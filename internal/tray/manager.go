package tray

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

// restartAfter is how long a badge process that exited on its own (no tray
// on this desktop, a crash) waits before the next try. A var for tests.
var restartAfter = 5 * time.Minute

// stopWait is how long Close waits for the child to exit after its stdin
// closes, before killing it.
const stopWait = 3 * time.Second

// Manager runs the badge process for the session helper: it starts it when
// the count goes above 0, sends it each state, and stops it at 0.
type Manager struct {
	open func()
	// command builds the child; default: this executable with Command.
	command func() *exec.Cmd

	mu       sync.Mutex
	child    *child
	failedAt time.Time // when a child last exited on its own
	closed   bool
}

type child struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{}
	// states holds the newest state for the writer; closing it ends the
	// child. The writer, not Set, blocks on a child that stops reading.
	states chan State
	last   State
	// stopping is set when the manager closed it, so its exit isn't a failure.
	stopping bool
}

// NewManager returns a manager whose badge calls open on a click.
func NewManager(open func()) *Manager {
	return &Manager{open: open, command: selfCommand}
}

func selfCommand() *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	cmd := exec.Command(exe, Command) // #nosec G204 -- this binary, a fixed subcommand
	hideWindow(cmd)
	return cmd
}

// Set shows count with tooltip, or stops the badge at 0.
func (m *Manager) Set(count int, tooltip string) {
	s := State{Count: count, Tooltip: tooltip}.clean()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	if s.Count == 0 {
		m.stopLocked()
		return
	}
	if m.child == nil {
		if !m.failedAt.IsZero() && time.Since(m.failedAt) < restartAfter {
			return
		}
		c, err := m.start()
		if err != nil {
			log.Printf("Consent tray: can't start: %v", err)
			m.failedAt = time.Now()
			return
		}
		m.child = c
	} else if m.child.last == s {
		return
	}
	c := m.child
	select { // keep only the newest state; never block the helper
	case c.states <- s:
	default:
		select {
		case <-c.states:
		default:
		}
		c.states <- s
	}
	c.last = s
}

// write sends each state to the child, and closes its stdin when states
// closes. A child that can't be written to is killed; wait records that.
func (m *Manager) write(c *child) {
	defer func() { _ = c.stdin.Close() }()
	for s := range c.states {
		line, _ := json.Marshal(s)
		if _, err := c.stdin.Write(append(line, '\n')); err != nil {
			log.Printf("Consent tray: lost the badge process: %v", err)
			_ = c.cmd.Process.Kill()
			return
		}
	}
}

// Close stops the badge for good.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	c := m.child
	m.stopLocked()
	m.mu.Unlock()
	if c != nil {
		select {
		case <-c.done:
		case <-time.After(stopWait):
			_ = c.cmd.Process.Kill()
		}
	}
}

// stopLocked closes the child's stdin (through its writer), which ends it;
// one that doesn't end within stopWait is killed.
func (m *Manager) stopLocked() {
	if m.child == nil {
		return
	}
	m.child.stopping = true
	close(m.child.states)
	c := m.child
	m.child = nil
	go func() {
		select {
		case <-c.done:
		case <-time.After(stopWait):
			_ = c.cmd.Process.Kill()
		}
	}()
}

func (m *Manager) start() (*child, error) {
	cmd := m.command()
	if cmd == nil {
		return nil, os.ErrNotExist
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = log.Writer()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &child{cmd: cmd, stdin: stdin, done: make(chan struct{}), states: make(chan State, 1)}
	go m.write(c)
	go m.readClicks(stdout)
	go m.wait(c)
	return c, nil
}

// readClicks calls open for each "open" line.
func (m *Manager) readClicks(stdout io.Reader) {
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if sc.Text() == openLine && m.open != nil {
			m.open()
		}
	}
}

// wait reaps the child; one that exits on its own holds restarts off for
// restartAfter.
func (m *Manager) wait(c *child) {
	err := c.cmd.Wait()
	close(c.done)
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.stopping {
		return
	}
	log.Printf("Consent tray: the badge process exited (%v); trying again in %v", err, restartAfter)
	m.failedAt = time.Now()
	if m.child == c {
		m.child = nil
	}
}
