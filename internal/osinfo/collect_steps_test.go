package osinfo

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/config"
	"sentinelgo/internal/osinfo/shared"
)

// fakeSteps writes distinct fields, like the real collectors.
func fakeSteps(delay time.Duration) []step {
	sleep := func() { time.Sleep(delay) }
	return []step{
		{"a", func(si *shared.SystemInfo) { sleep(); si.SerialNumber = "SN1" }},
		{"b", func(si *shared.SystemInfo) { sleep(); si.FQDN = shared.String("host.example") }},
		{"c", func(si *shared.SystemInfo) { sleep(); si.TPMVersion = "2.0" }},
		{"d", func(si *shared.SystemInfo) { sleep(); si.GPUs = []shared.GPU{{}} }},
		{"e", func(si *shared.SystemInfo) { sleep(); si.ChassisType = shared.String("laptop") }},
		{"f", func(si *shared.SystemInfo) { sleep(); si.AssetTag = "tag" }},
	}
}

// Parallel and one-at-a-time collection produce the same SystemInfo.
func TestRunSteps_ParallelMatchesSequential(t *testing.T) {
	var seq, par shared.SystemInfo
	runSteps(&seq, fakeSteps(0), 1)
	runSteps(&par, fakeSteps(0), 4)
	if !reflect.DeepEqual(seq, par) {
		t.Fatalf("parallel result differs:\nseq %+v\npar %+v", seq, par)
	}
	if seq.SerialNumber != "SN1" || seq.AssetTag != "tag" {
		t.Fatalf("steps did not run: %+v", seq)
	}
}

func TestRunSteps_RunsWorkersAtATime(t *testing.T) {
	const delay = 50 * time.Millisecond
	var si shared.SystemInfo
	start := time.Now()
	timings := runSteps(&si, fakeSteps(delay), 3) // 6 steps, 3 at a time: 2 rounds
	took := time.Since(start)
	if took >= 5*delay {
		t.Errorf("6 steps 3 at a time took %v, want about %v", took, 2*delay)
	}
	if len(timings) != 6 || timings[0].Name != "a" || timings[5].Name != "f" {
		t.Fatalf("timings not in step order: %+v", timings)
	}
	for _, tm := range timings {
		if tm.Millis < delay.Milliseconds()-5 {
			t.Errorf("%s took %dms, want about %v", tm.Name, tm.Millis, delay)
		}
	}
}

// A panicking collector leaves its fields empty; the others still run (#677).
func TestRunSteps_PanicIsRecovered(t *testing.T) {
	steps := []step{
		{"ok-1", func(si *shared.SystemInfo) { si.FQDN = shared.String("host.example") }},
		{"boom", func(*shared.SystemInfo) { panic("collector bug") }},
		{"ok-2", func(si *shared.SystemInfo) { si.TPMVersion = "2.0" }},
	}
	var si shared.SystemInfo
	timings := runSteps(&si, steps, 2)
	if si.FQDN == nil || *si.FQDN != "host.example" || si.TPMVersion != "2.0" {
		t.Fatalf("other collectors must still run: %+v", si)
	}
	if !timings[1].Panicked || timings[0].Panicked || timings[2].Panicked {
		t.Fatalf("only boom should be marked panicked: %+v", timings)
	}
}

func TestRunSteps_ZeroWorkersStillRuns(t *testing.T) {
	var si shared.SystemInfo
	runSteps(&si, fakeSteps(0), 0)
	if si.SerialNumber != "SN1" {
		t.Fatal("workers < 1 should run one at a time, not skip")
	}
}

func TestCollectBounded_PanicIsAnError(t *testing.T) {
	_, err := CollectBounded(context.Background(), time.Second, func() *shared.SystemInfo { panic("bug") })
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("err = %v, want a recovered panic", err)
	}
}

func TestCollectBounded_Timeout(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	_, err := CollectBounded(context.Background(), 20*time.Millisecond, func() *shared.SystemInfo {
		<-release
		return &shared.SystemInfo{}
	})
	if !errors.Is(err, ErrCollectTimeout) {
		t.Fatalf("err = %v, want ErrCollectTimeout", err)
	}
}

func TestCollectBounded_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	release := make(chan struct{})
	defer close(release)
	_, err := CollectBounded(ctx, time.Hour, func() *shared.SystemInfo { <-release; return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestCollectBounded_NilAndOK(t *testing.T) {
	if _, err := CollectBounded(context.Background(), time.Second, func() *shared.SystemInfo { return nil }); err == nil {
		t.Fatal("a nil result should be an error")
	}
	si, err := CollectBounded(context.Background(), time.Second, func() *shared.SystemInfo {
		return &shared.SystemInfo{Hostname: "h"}
	})
	if err != nil || si.Hostname != "h" {
		t.Fatalf("got %+v, %v", si, err)
	}
}

// Every real collector has a unique name (they are the timing labels).
func TestCollectSteps_UniqueNames(t *testing.T) {
	seen := map[string]bool{}
	for _, st := range collectSteps(&config.Config{}) {
		if seen[st.name] {
			t.Fatalf("duplicate step name %q", st.name)
		}
		seen[st.name] = true
	}
	if len(seen) < 25 {
		t.Fatalf("only %d steps; a collector went missing", len(seen))
	}
}

// Live: collects this machine once with the real collectors, one at a time
// and in parallel, and logs the timings (#677).
func TestCollectFor_LiveTimings(t *testing.T) {
	if testing.Short() {
		t.Skip("runs every collector on this machine")
	}
	prev := collectWorkers
	t.Cleanup(func() { collectWorkers = prev })
	for _, workers := range []int{1, 4} {
		collectWorkers = workers
		start := time.Now()
		si := CollectFor(&config.Config{})
		if si == nil {
			t.Skip("host.Info failed on this machine")
		}
		t.Logf("%d at a time: %v", workers, time.Since(start).Round(time.Millisecond))
		for _, tm := range LastTimings() {
			if tm.Millis >= 200 || tm.Panicked {
				t.Logf("  %-18s %6dms panicked=%v", tm.Name, tm.Millis, tm.Panicked)
			}
		}
	}
}

// useFakeSteps makes CollectFor run steps instead of the real collectors.
func useFakeSteps(t *testing.T, steps []step) {
	t.Helper()
	prev := collectStepsFn
	collectStepsFn = func(*config.Config) []step { return steps }
	t.Cleanup(func() { collectStepsFn = prev })
}

// CollectFor fills the host fields, runs the steps and keeps their timings.
func TestCollectFor_RunsStepsAndKeepsTimings(t *testing.T) {
	useFakeSteps(t, fakeSteps(0))
	si := CollectFor(&config.Config{CurrentVersion: "v9.9.9"})
	if si == nil {
		t.Skip("host.Info failed on this machine")
	}
	if si.AgentVersion != "v9.9.9" || si.Hostname == "" || si.SerialNumber != "SN1" || si.AssetTag != "tag" {
		t.Fatalf("CollectFor = %+v, want the host fields, the version and the steps' fields", si)
	}
	timings := LastTimings()
	if len(timings) != len(fakeSteps(0)) || timings[0].Name != "a" {
		t.Fatalf("LastTimings() = %+v, want the six fake steps in order", timings)
	}
	if CollectFor(nil) == nil {
		t.Fatal("CollectFor(nil) = nil, want an empty config to be used")
	}
}

func TestCollectWithTimeout(t *testing.T) {
	useFakeSteps(t, fakeSteps(0))
	si, err := CollectWithTimeout(context.Background(), &config.Config{}, time.Minute)
	if err != nil {
		if si == nil && strings.Contains(err.Error(), "no data") {
			t.Skip("host.Info failed on this machine")
		}
		t.Fatalf("CollectWithTimeout: %v", err)
	}
	if si.SerialNumber != "SN1" {
		t.Fatalf("CollectWithTimeout = %+v, want the steps' fields", si)
	}

	started, block := make(chan struct{}), make(chan struct{})
	useFakeSteps(t, []step{{"hang", func(*shared.SystemInfo) { close(started); <-block }}})
	_, err = CollectWithTimeout(context.Background(), &config.Config{}, 20*time.Millisecond)
	// The timed-out collection goes on in the background, reading
	// collectStepsFn and collectWorkers. Let it finish before the cleanup
	// restores them: it has once it stored its timings.
	<-started
	close(block)
	deadline := time.Now().Add(5 * time.Second)
	for !slices.ContainsFunc(LastTimings(), func(tm Timing) bool { return tm.Name == "hang" }) {
		if time.Now().After(deadline) {
			t.Fatal("the timed-out collection did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	if !errors.Is(err, ErrCollectTimeout) {
		t.Fatalf("hung collector: err = %v, want ErrCollectTimeout", err)
	}
}

// Every real collector runs once without a panic. Under -short it runs only
// on Linux, where the collectors read /proc and /sys and finish in seconds;
// on Windows and macOS many start PowerShell or system_profiler.
func TestCollectSteps_RealCollectorsRun(t *testing.T) {
	if testing.Short() && runtime.GOOS != "linux" {
		t.Skip("runs every collector on this machine")
	}
	var si shared.SystemInfo
	for _, tm := range runSteps(&si, collectSteps(&config.Config{}), collectWorkers) {
		if tm.Panicked {
			t.Errorf("collector %s panicked", tm.Name)
		}
	}
	if si.OSInformation.OSName == "" {
		t.Error("os_information left empty")
	}
}
