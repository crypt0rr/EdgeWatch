//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const scannerSupervisorSignalChildEnv = "EDGEWATCH_TEST_SCANNER_SUPERVISOR_SIGNAL"

// supervisorPoolTestLease leases an identity that the supervisor's launch
// request accepts.
type supervisorPoolTestLease struct{ supervisorTestLease }

func (lease *supervisorPoolTestLease) identity() (int, int, bool) {
	return ScannerIdentityPoolUIDStart, ScannerIdentityPoolUIDStart, true
}

func supervisorTestFrame(state byte) []byte {
	frame := validSupervisorTestFrame()
	frame[8] = state
	return frame
}

// standInSupervisor is a shell in the place of the supervisor: it holds the
// result socket and ends as the test wants it to.
type standInSupervisor struct {
	invocation *scannerSupervisorInvocation
	command    *exec.Cmd
	stdin      io.WriteCloser
}

func startStandInSupervisor(t *testing.T, lease identityLease, script string, frames ...[]byte) *standInSupervisor {
	t.Helper()
	invocation, peer, _ := newTestSupervisorInvocation(t, lease)
	command := exec.Command("/bin/sh", "-c", script)
	command.ExtraFiles = []*os.File{peer}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	if err := invocation.started(); err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		sendSupervisorTestFrame(t, peer, frame)
	}
	// The process now holds the only other end of the result socket.
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("stand-in supervisor announced %q, %v; want ready", line, err)
	}
	return &standInSupervisor{invocation: invocation, command: command, stdin: stdin}
}

func TestScannerSupervisorEndWithoutCompletionReleasesOnlyBeforeScannerStart(t *testing.T) {
	const (
		waiting        = "echo ready; exec sleep 300"
		ignoresSIGTERM = `trap "" TERM; echo ready; read -r line; exit 1`
		exitsCleanly   = "echo ready; read -r line; exit 0"
	)
	starting := supervisorTestFrame(scannerSupervisorFrameStarting)
	cancel := func(t *testing.T, supervisor *standInSupervisor) {
		t.Helper()
		if err := supervisor.invocation.cancel(supervisor.command); err != nil {
			t.Fatalf("cancel supervisor: %v", err)
		}
	}
	signal := func(signal os.Signal) func(*testing.T, *standInSupervisor) {
		return func(t *testing.T, supervisor *standInSupervisor) {
			t.Helper()
			if err := supervisor.command.Process.Signal(signal); err != nil {
				t.Fatalf("signal supervisor: %v", err)
			}
		}
	}
	exit := func(t *testing.T, supervisor *standInSupervisor) {
		t.Helper()
		if err := supervisor.stdin.Close(); err != nil {
			t.Fatalf("let supervisor exit: %v", err)
		}
	}
	for _, test := range []struct {
		name     string
		script   string
		frames   [][]byte
		stop     []func(*testing.T, *standInSupervisor)
		released bool
	}{
		{name: "cancellation before the start frame", script: waiting,
			stop: []func(*testing.T, *standInSupervisor){cancel}, released: true},
		{name: "cancellation after the start frame", script: waiting, frames: [][]byte{starting},
			stop: []func(*testing.T, *standInSupervisor){cancel}},
		{name: "cancellation after an unclean frame", script: waiting, frames: [][]byte{supervisorTestFrame(scannerSupervisorFrameUnclean)},
			stop: []func(*testing.T, *standInSupervisor){cancel}},
		{name: "SIGKILL after a cancellation", script: ignoresSIGTERM,
			stop: []func(*testing.T, *standInSupervisor){cancel, signal(syscall.SIGKILL)}},
		{name: "SIGKILL without a cancellation", script: waiting,
			stop: []func(*testing.T, *standInSupervisor){signal(syscall.SIGKILL)}},
		{name: "SIGTERM without a cancellation", script: waiting,
			stop: []func(*testing.T, *standInSupervisor){signal(syscall.SIGTERM)}},
		{name: "exit status after a cancellation", script: ignoresSIGTERM,
			stop: []func(*testing.T, *standInSupervisor){cancel, exit}},
		{name: "exit after the start frame", script: exitsCleanly, frames: [][]byte{starting},
			stop: []func(*testing.T, *standInSupervisor){exit}},
		{name: "exit without a frame", script: exitsCleanly,
			stop: []func(*testing.T, *standInSupervisor){exit}},
		{name: "second start frame before the clean frame", script: exitsCleanly, frames: [][]byte{starting, starting, validSupervisorTestFrame()},
			stop: []func(*testing.T, *standInSupervisor){exit}},
		{name: "unclean frame after the start frame", script: exitsCleanly, frames: [][]byte{starting, supervisorTestFrame(scannerSupervisorFrameUnclean)},
			stop: []func(*testing.T, *standInSupervisor){exit}},
		{name: "clean frame after the start frame", script: exitsCleanly, frames: [][]byte{starting, validSupervisorTestFrame()},
			stop: []func(*testing.T, *standInSupervisor){exit}, released: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lease := &supervisorTestLease{identityOK: true}
			supervisor := startStandInSupervisor(t, lease, test.script, test.frames...)
			for _, stop := range test.stop {
				stop(t, supervisor)
			}
			_ = supervisor.command.Wait()

			proofErr := supervisor.invocation.verifyProcessTree()
			finishErr := supervisor.invocation.finish(true)
			if test.released {
				if proofErr != nil || finishErr != nil || lease.releases != 1 || lease.quarantines != 0 {
					t.Fatalf("ended %v: proof %v, finish %v, releases %d, quarantines %d; want one release", supervisor.command.ProcessState, proofErr, finishErr, lease.releases, lease.quarantines)
				}
				return
			}
			var quarantined *IdentityQuarantinedError
			if proofErr == nil || !errors.As(finishErr, &quarantined) || quarantined.UID != 61000 || lease.releases != 0 || lease.quarantines != 1 {
				t.Fatalf("ended %v: proof %v, finish %v, releases %d, quarantines %d; want one quarantine", supervisor.command.ProcessState, proofErr, finishErr, lease.releases, lease.quarantines)
			}
		})
	}
}

// prepareProductionSupervisor prepares program as a scanner of the production
// supervisor, which TestMain runs in a child process.
func prepareProductionSupervisor(ctx context.Context, t *testing.T, lease identityLease, program ...string) (*ScannerInvocation, *exec.Cmd) {
	t.Helper()
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	policy := scannerPreparationPolicy(helper)
	policy.identityAllocator = func(context.Context) (identityLease, error) { return lease, nil }
	command := exec.CommandContext(ctx, program[0], program[1:]...)
	command.WaitDelay = time.Minute
	invocation, err := prepareLinuxScannerInvocation(ctx, command, policy, false)
	if err != nil {
		t.Fatalf("prepare scanner invocation: %v", err)
	}
	invocation.InstallCancellation(command)
	return invocation, command
}

func startProductionSupervisor(t *testing.T, invocation *ScannerInvocation, command *exec.Cmd) {
	t.Helper()
	if err := command.Start(); err != nil {
		t.Fatalf("start supervisor: %v; %v", err, invocation.StartFailed(true))
	}
	if err := invocation.Started(); err != nil {
		t.Errorf("send launch request: %v", err)
	}
}

// cancelSupervisorsDuringTheirStart cancels scanners at many moments of their
// start and requires that each one returns its identity. The result holds for
// every timing, so the delays need no precision.
func cancelSupervisorsDuringTheirStart(t *testing.T, count int, longest time.Duration) {
	t.Helper()
	for index := range count {
		lease := &supervisorPoolTestLease{supervisorTestLease{livenessFile: scannerLivenessTestFile(t)}}
		ctx, cancel := context.WithCancel(context.Background())
		invocation, command := prepareProductionSupervisor(ctx, t, lease, "/bin/sleep", "300")
		startProductionSupervisor(t, invocation, command)
		timer := time.AfterFunc(longest*time.Duration(index)/time.Duration(count), cancel)
		_ = command.Wait()
		timer.Stop()
		cancel()
		proofErr := invocation.VerifyProcessTree()
		if err := invocation.Finish(proofErr == nil); err != nil || lease.releases != 1 || lease.quarantines != 0 {
			t.Fatalf("cancellation %d ended the supervisor with %v: proof %v, finish %v, releases %d, quarantines %d; want one release", index, command.ProcessState, proofErr, err, lease.releases, lease.quarantines)
		}
	}
}

func TestScannerSupervisorCanceledDuringItsStartReleasesTheIdentity(t *testing.T) {
	cancelSupervisorsDuringTheirStart(t, 60, 30*time.Millisecond)
}

func TestScannerSupervisorAnnouncesTheStartBeforeItsCompletion(t *testing.T) {
	lease := &supervisorPoolTestLease{supervisorTestLease{livenessFile: scannerLivenessTestFile(t)}}
	invocation, command := prepareProductionSupervisor(context.Background(), t, lease, "/bin/true")
	startProductionSupervisor(t, invocation, command)
	_ = command.Wait()
	implementation := invocation.implementation.(*scannerSupervisorInvocation)
	for _, want := range [][]byte{supervisorTestFrame(scannerSupervisorFrameStarting), supervisorTestFrame(scannerSupervisorFrameClean), {}} {
		message := make([]byte, 2*scannerSupervisorFrameSize)
		n, _, _, _, err := unix.Recvmsg(int(implementation.resultRead.Fd()), message, nil, 0)
		if err != nil || !bytes.Equal(message[:max(n, 0)], want) {
			t.Fatalf("supervisor frame = %x, %v; want %x", message[:max(n, 0)], err, want)
		}
	}
	if err := invocation.Finish(false); err == nil || lease.quarantines != 1 {
		t.Fatalf("finish without cleanup = %v, quarantines %d", err, lease.quarantines)
	}
}

// TestScannerSupervisorSignalChild is the child process of
// TestScannerSupervisorKeepsItsSignalHandlerAfterCompletion.
func TestScannerSupervisorSignalChild(t *testing.T) {
	if os.Getenv(scannerSupervisorSignalChildEnv) != "1" {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := execScannerSupervisor(flag.Args()); err == nil {
		t.Fatal("supervisor accepted an empty launch request")
	}
	// The kernel delivers a signal for the calling thread before the call
	// returns, so a default action would end the process here.
	if err := unix.Tgkill(os.Getpid(), unix.Gettid(), unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
}

func TestScannerSupervisorKeepsItsSignalHandlerAfterCompletion(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	request, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer request.Close()
	results, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(results[0])
	result := os.NewFile(uintptr(results[1]), "scanner supervisor signal result")
	defer result.Close()
	args := []string{"-test.run=^TestScannerSupervisorSignalChild$"}
	if coverageDir := currentTestCoverageDirectory(); coverageDir != "" {
		args = append(args, "-test.gocoverdir="+coverageDir)
	}
	command := exec.Command(executable, append(args, "--", "--files", "0", "--request-fd", "3", "--result-fd", "4")...)
	command.Env = append(os.Environ(), scannerSupervisorSignalChildEnv+"=1")
	command.ExtraFiles = []*os.File{request, result}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("supervisor after its completion frame: %v; output %q", err, strings.TrimSpace(string(output)))
	}
}
