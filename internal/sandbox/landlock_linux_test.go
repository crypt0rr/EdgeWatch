//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// hardenCheck asks the test binary to harden itself and exec a second copy
// that verifies the core limit and mapping filter were inherited.
const hardenCheck = "harden-check"
const hardenExecCheck = "harden-exec-check"
const hardenNonzeroCheck = "harden-nonzero-check"
const hardenZeroLandlock = "harden-zero-landlock"
const hardenNonzeroLandlock = "harden-nonzero-landlock"
const hardenLandlockZeroCheck = "harden-landlock-zero-check"
const hardenLandlockNonzeroCheck = "harden-landlock-nonzero-check"

const nonzeroCoredumpFilter = 0x1

const privateTemporaryProcFDCheck = "private-temporary-proc-fd-check"

const malformedSeccompNotificationChild = "--test-malformed-seccomp-notification"

// TestMain lets the test binary stand in for the EdgeWatch executable as the
// sandbox-exec command, and harden a process of its own.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == malformedSeccompNotificationChild {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "malformed seccomp notification test child arguments")
			os.Exit(1)
		}
		if err := runMalformedSeccompNotificationTestChild(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == hardenZeroLandlock {
		if err := HardenProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		execLandlockHardenCheck(hardenLandlockZeroCheck)
	}
	if len(os.Args) > 1 && os.Args[1] == hardenNonzeroLandlock {
		if err := setCoredumpFilterForTest(nonzeroCoredumpFilter); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		execLandlockHardenCheck(hardenLandlockNonzeroCheck)
	}
	if len(os.Args) > 1 && os.Args[1] == ExecCommand {
		if err := Exec(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(126)
		}
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == hardenLandlockZeroCheck {
		if err := expectCoredumpFilterWriteDenied(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := HardenProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := verifyHardenedProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		execHardenedCheck()
	}
	if len(os.Args) > 1 && os.Args[1] == hardenLandlockNonzeroCheck {
		if err := expectCoredumpFilterWriteDenied(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		err := HardenProcess()
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("current filter is %#x, want zero", nonzeroCoredumpFilter)) {
			fmt.Fprintf(os.Stderr, "HardenProcess error = %v, want refusal of inherited filter %#x\n", err, nonzeroCoredumpFilter)
			os.Exit(1)
		}
		fmt.Println("nonzero inherited coredump filter refused")
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == hardenNonzeroCheck {
		if err := setCoredumpFilterForTest(nonzeroCoredumpFilter); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := HardenProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := verifyHardenedProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		execHardenedCheck()
	}
	if len(os.Args) > 1 && os.Args[1] == hardenCheck {
		if err := HardenProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := verifyHardenedProcess(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		execHardenedCheck()
	}
	if len(os.Args) > 1 && os.Args[1] == hardenExecCheck {
		filter, err := readCoredumpFilter()
		var limit unix.Rlimit
		if err == nil {
			err = unix.Getrlimit(unix.RLIMIT_CORE, &limit)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if filter != 0 || limit.Cur != 0 || limit.Max != 0 {
			fmt.Fprintf(os.Stderr, "exec inherited core limit %d/%d, coredump filter %#x\n", limit.Cur, limit.Max, filter)
			os.Exit(1)
		}
		fmt.Println("inherited core limit 0/0 and coredump filter 0")
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == privateTemporaryProcFDCheck {
		dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		targetFlags, targetErr := unix.FcntlInt(3, unix.F_GETFL, 0)
		xmlFlags, xmlErr := unix.FcntlInt(4, unix.F_GETFL, 0)
		if err == nil {
			err = targetErr
		}
		if err == nil {
			err = xmlErr
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("uid=%d gid=%d dumpable=%d target-access=%d xml-access=%d\n", os.Geteuid(), os.Getegid(), dumpable, targetFlags&unix.O_ACCMODE, xmlFlags&unix.O_ACCMODE)
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func execLandlockHardenCheck(target string) {
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Production EdgeWatch is below /usr, which the notifier profile can
	// execute. The Go test binary lives in the build directory instead, so
	// grant this exact file the same read/execute access for the test process.
	paths := append(profilePaths(Notifier, os.Getenv), landlockPath{path: executable, access: landlockExecute})
	runtime.LockOSThread()
	if err := restrictSelf(paths, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := unix.Exec(executable, []string{executable, target}, os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execHardenedCheck() {
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := unix.Exec(executable, []string{executable, hardenExecCheck}, os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func verifyHardenedProcess() error {
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	var limit unix.Rlimit
	if err == nil {
		err = unix.Getrlimit(unix.RLIMIT_CORE, &limit)
	}
	if err != nil {
		return err
	}
	filter, err := readCoredumpFilter()
	if err != nil {
		return err
	}
	if dumpable != 0 || limit.Cur != 0 || limit.Max != 0 || filter != 0 {
		return fmt.Errorf("hardened state = dumpable %d, core limit %d/%d, coredump filter %#x", dumpable, limit.Cur, limit.Max, filter)
	}
	return nil
}

func setCoredumpFilterForTest(filter uint64) error {
	file, err := os.OpenFile(procCoredumpFilter, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	written, writeErr := fmt.Fprintf(file, "%x", filter)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if written == 0 {
		return errors.New("coredump filter test setup wrote no bytes")
	}
	if closeErr != nil {
		return closeErr
	}
	got, err := readCoredumpFilter()
	if err != nil {
		return err
	}
	if got != filter {
		return fmt.Errorf("test coredump filter = %#x, want %#x", got, filter)
	}
	return nil
}

func expectCoredumpFilterWriteDenied() error {
	file, err := os.OpenFile(procCoredumpFilter, os.O_WRONLY, 0)
	if err == nil {
		_ = file.Close()
		return errors.New("Landlock unexpectedly allowed writing the coredump filter")
	}
	if !errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("open coredump filter for write = %w, want permission denied", err)
	}
	return nil
}

func requireLandlock(t *testing.T) int {
	t.Helper()
	abi, err := landlockVersion()
	if err != nil {
		t.Skipf("this kernel offers no Landlock: %v", err)
	}
	return abi
}

func TestParseExecArgs(t *testing.T) {
	t.Parallel()
	request, err := parseExecArgs([]string{"--profile", "scanner", "--files", "2", "--", "/usr/bin/nmap", "--privileged", "-oX", "/dev/fd/3"})
	if err != nil || request.profile != Scanner || request.files != 2 || request.seccomp || strings.Join(request.argv, " ") != "/usr/bin/nmap --privileged -oX /dev/fd/3" {
		t.Fatalf("parse = %+v %v", request, err)
	}
	request, err = parseExecArgs([]string{"--seccomp", "--files", "0", "--profile", "notifier", "--", "/usr/local/bin/edgewatch", "notify-send"})
	if err != nil || request.profile != Notifier || !request.seccomp || request.files != 0 {
		t.Fatalf("notifier parse = %+v %v", request, err)
	}
	request, err = parseExecArgs([]string{"--profile", "scanner", "--files", "1", "--file-size-limit", "16777217", "--", "/usr/bin/nmap", "-oX", "/dev/fd/3"})
	if err != nil || request.fileSizeLimit != 16777217 || request.resourceOnly {
		t.Fatalf("Landlock file-size-limit parse = %+v %v", request, err)
	}
	request, err = parseExecArgs([]string{"--profile", "scanner", "--files", "1", "--resource-only", "--file-size-limit", "16777217", "--", "/usr/bin/nmap", "-oX", "/dev/fd/3"})
	if err != nil || request.fileSizeLimit != 16777217 || !request.resourceOnly {
		t.Fatalf("resource-only file-size-limit parse = %+v %v", request, err)
	}
	request, err = parseExecArgs([]string{"--profile", "scanner", "--files", "16", "--seccomp", "--liveness-fd", "18", "--", "/usr/bin/nmap"})
	if err != nil || request.livenessFD != 18 {
		t.Fatalf("maximum in-range liveness descriptor = %+v, %v; want fd 18", request, err)
	}
	for name, args := range map[string][]string{
		"empty":                        nil,
		"no profile":                   {"--files", "0", "--", "/usr/bin/nmap", "-n", "x"},
		"unknown profile":              {"--profile", "daemon", "--files", "0", "--", "/usr/bin/nmap"},
		"no program":                   {"--profile", "scanner", "--files", "0", "--"},
		"no separator":                 {"--profile", "scanner", "--files", "0", "/usr/bin/nmap", "-n"},
		"bad count":                    {"--profile", "scanner", "--files", "x", "--", "/usr/bin/nmap"},
		"negative":                     {"--profile", "scanner", "--files", "-1", "--", "/usr/bin/nmap"},
		"negative liveness descriptor": {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "-1", "--", "/usr/bin/nmap"},
		"liveness descriptor above inherited range": {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "19", "--", "/usr/bin/nmap"},
		"liveness descriptor uint32 maximum":        {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "4294967295", "--", "/usr/bin/nmap"},
		"liveness descriptor uint32 overflow":       {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "4294967296", "--", "/usr/bin/nmap"},
		"liveness descriptor high word alias":       {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "4294967299", "--", "/usr/bin/nmap"},
		"liveness descriptor oversized text":        {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "18446744073709551616", "--", "/usr/bin/nmap"},
		"liveness descriptor outside request files": {"--profile", "scanner", "--files", "1", "--seccomp", "--liveness-fd", "4", "--", "/usr/bin/nmap"},
		"too many files":                            {"--profile", "scanner", "--files", "17", "--", "/usr/bin/nmap"},
		"no count":                                  {"--profile", "scanner", "--", "/usr/bin/nmap"},
		"profile twice":                             {"--profile", "scanner", "--profile", "notifier", "--files", "0", "--", "/usr/bin/nmap"},
		"count twice":                               {"--profile", "scanner", "--files", "0", "--files", "1", "--", "/usr/bin/nmap"},
		"dangling flag":                             {"--profile"},
		"dangling count":                            {"--profile", "scanner", "--files"},
		"unknown flag":                              {"--profile", "scanner", "--files", "0", "--network", "--", "/usr/bin/nmap"},
		"legacy global temporary grant":             {"--profile", "scanner", "--files", "0", "--tmp", "--", "/usr/local/bin/naabu"},
		"private temporary notifier":                {"--profile", "notifier", "--files", "0", "--private-tmp", "--private-root-fd", "3", "--private-leaf-fd", "4", "--control-fd", "5", "--", "/usr/local/bin/edgewatch"},
		"zero file-size limit":                      {"--profile", "scanner", "--files", "0", "--file-size-limit", "0", "--", "/usr/bin/nmap"},
		"negative file-size limit":                  {"--profile", "scanner", "--files", "0", "--file-size-limit", "-1", "--", "/usr/bin/nmap"},
		"missing file-size limit value":             {"--profile", "scanner", "--files", "0", "--file-size-limit"},
		"duplicate file-size limit":                 {"--profile", "scanner", "--files", "0", "--file-size-limit", "1", "--file-size-limit", "2", "--", "/usr/bin/nmap"},
		"duplicate resource-only":                   {"--profile", "scanner", "--files", "0", "--resource-only", "--resource-only", "--file-size-limit", "1", "--", "/usr/bin/nmap"},
		"notifier file-size limit":                  {"--profile", "notifier", "--files", "0", "--file-size-limit", "16777217", "--", "/usr/bin/edgewatch"},
		"resource-only notifier":                    {"--profile", "notifier", "--files", "0", "--resource-only", "--file-size-limit", "16777217", "--", "/usr/bin/edgewatch"},
		"resource-only without limit":               {"--profile", "scanner", "--files", "0", "--resource-only", "--", "/usr/bin/nmap"},
		"file-size limit with private temp":         {"--profile", "scanner", "--files", "0", "--file-size-limit", "16777217", "--private-tmp", "--private-root-fd", "3", "--private-leaf-fd", "4", "--control-fd", "5", "--", "/usr/local/bin/naabu"},
	} {
		if _, err := parseExecArgs(args); err == nil || !strings.Contains(err.Error(), "usage: sandbox-exec") {
			t.Errorf("%s: parse = %v, want usage", name, err)
		}
	}
	request, err = parseExecArgs([]string{"--profile", "scanner", "--files", "1", "--liveness-fd", "3", "--resource-only", "--file-size-limit", "16777217", "--seccomp", "--", "/usr/bin/nmap"})
	if err != nil || !request.resourceOnly || !request.seccomp || request.fileSizeLimit != 16777217 || request.profile != Scanner {
		t.Fatalf("identity-only resource limit with seccomp = %+v, %v; want valid scanner launch", request, err)
	}
	if _, err := parseExecArgs([]string{"--profile", "scanner", "--files", "0", "--identity-only", "--seccomp", "--", "/usr/bin/nmap"}); err == nil || !strings.Contains(err.Error(), "usage: sandbox-exec") {
		t.Fatal("scanner seccomp request without an inherited liveness descriptor was accepted")
	}
	if _, err := parseExecArgs([]string{"--profile", "scanner", "--files", "0", "--", "nmap"}); err == nil || !strings.Contains(err.Error(), "not an absolute path") {
		t.Fatalf("relative program = %v", err)
	}
	if err := execLandlocked([]string{"--files"}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("sandbox-exec with bad arguments = %v", err)
	}
}

func TestSetFileSizeLimitWithOps(t *testing.T) {
	t.Parallel()

	const requested = uint64(16<<20 + 1)
	readErr := errors.New("getrlimit failed")
	writeErr := errors.New("setrlimit failed")
	tests := []struct {
		name       string
		zeroLimit  bool
		initial    unix.Rlimit
		getErrors  map[int]error
		setError   error
		readback   *unix.Rlimit
		wantErr    string
		wantSet    bool
		wantGetNum int
	}{
		{name: "zero limit", zeroLimit: true, wantErr: "file-size limit must be greater than zero"},
		{name: "read inherited limit", getErrors: map[int]error{1: readErr}, wantErr: "read inherited RLIMIT_FSIZE: getrlimit failed", wantGetNum: 1},
		{name: "hard limit too small", initial: unix.Rlimit{Cur: requested, Max: requested - 1}, wantErr: "inherited RLIMIT_FSIZE hard limit", wantGetNum: 1},
		{name: "set failure", initial: unix.Rlimit{Cur: requested * 2, Max: requested * 2}, setError: writeErr, wantErr: "set RLIMIT_FSIZE: setrlimit failed", wantSet: true, wantGetNum: 1},
		{name: "readback failure", initial: unix.Rlimit{Cur: requested * 2, Max: requested * 2}, getErrors: map[int]error{2: readErr}, wantErr: "verify RLIMIT_FSIZE: getrlimit failed", wantSet: true, wantGetNum: 2},
		{name: "mismatched readback", initial: unix.Rlimit{Cur: requested * 2, Max: requested * 2}, readback: &unix.Rlimit{Cur: requested, Max: requested + 1}, wantErr: "RLIMIT_FSIZE is", wantSet: true, wantGetNum: 2},
		{name: "sets exact soft and hard limits", initial: unix.Rlimit{Cur: requested * 2, Max: requested * 2}, readback: &unix.Rlimit{Cur: requested, Max: requested}, wantSet: true, wantGetNum: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			limit := requested
			if test.zeroLimit {
				limit = 0
			}
			getCount := 0
			setCount := 0
			var gotSet unix.Rlimit
			ops := fileSizeLimitOps{
				getrlimit: func(resource int, limit *unix.Rlimit) error {
					if resource != unix.RLIMIT_FSIZE {
						t.Fatalf("Getrlimit resource = %d, want RLIMIT_FSIZE", resource)
					}
					getCount++
					if err := test.getErrors[getCount]; err != nil {
						return err
					}
					if getCount == 1 || test.readback == nil {
						*limit = test.initial
					} else {
						*limit = *test.readback
					}
					return nil
				},
				setrlimit: func(resource int, limit *unix.Rlimit) error {
					if resource != unix.RLIMIT_FSIZE {
						t.Fatalf("Setrlimit resource = %d, want RLIMIT_FSIZE", resource)
					}
					setCount++
					gotSet = *limit
					return test.setError
				},
			}

			err := setFileSizeLimitWithOps(limit, ops)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("setFileSizeLimitWithOps() = %v, want success", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("setFileSizeLimitWithOps() = %v, want error containing %q", err, test.wantErr)
			}
			if test.wantSet && (setCount != 1 || gotSet != (unix.Rlimit{Cur: requested, Max: requested})) {
				t.Fatalf("Setrlimit calls/value = %d/%+v, want one call with exact %d/%d", setCount, gotSet, requested, requested)
			}
			if !test.wantSet && setCount != 0 {
				t.Fatalf("Setrlimit calls = %d, want none", setCount)
			}
			if getCount != test.wantGetNum {
				t.Fatalf("Getrlimit calls = %d, want %d", getCount, test.wantGetNum)
			}
		})
	}
}

func TestHandledAccessFollowsTheABI(t *testing.T) {
	t.Parallel()
	abi1 := handledAccess(1)
	if abi1&unix.LANDLOCK_ACCESS_FS_MAKE_REG == 0 || abi1&(unix.LANDLOCK_ACCESS_FS_REFER|unix.LANDLOCK_ACCESS_FS_TRUNCATE) != 0 {
		t.Fatalf("ABI 1 access = %#x", abi1)
	}
	if handledAccess(2)&unix.LANDLOCK_ACCESS_FS_REFER == 0 || handledAccess(2)&unix.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		t.Fatalf("ABI 2 access = %#x", handledAccess(2))
	}
	if handledAccess(6)&unix.LANDLOCK_ACCESS_FS_TRUNCATE == 0 || handledAccess(6)&unix.LANDLOCK_ACCESS_FS_IOCTL_DEV != 0 {
		t.Fatalf("ABI 6 access = %#x, want TRUNCATE without IOCTL_DEV", handledAccess(6))
	}
	if handledScopes(5) != 0 || handledScopes(6) != unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET|unix.LANDLOCK_SCOPE_SIGNAL {
		t.Fatalf("scopes = %#x, %#x", handledScopes(5), handledScopes(6))
	}
}

// onRestrictedThread runs fn on an OS thread restricted with Landlock to
// paths and inherited. The thread is never unlocked, so it ends with the
// goroutine and the restriction reaches no other code of the test.
func onRestrictedThread(t *testing.T, paths []landlockPath, inherited []int, fn func() map[string]error) map[string]error {
	t.Helper()
	results := make(chan map[string]error, 1)
	go func() {
		runtime.LockOSThread()
		if err := restrictSelf(paths, inherited); err != nil {
			results <- map[string]error{"restrict": err}
			return
		}
		results <- fn()
	}()
	return <-results
}

func tryOpen(path string, flags int) error {
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0o600)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

func checkAccess(t *testing.T, got map[string]error, allowed, denied []string) {
	t.Helper()
	if err := got["restrict"]; err != nil {
		t.Fatal(err)
	}
	for _, name := range allowed {
		if err := got[name]; err != nil {
			t.Errorf("%s: %v, want allowed", name, err)
		}
	}
	for _, name := range denied {
		if err := got[name]; !errors.Is(err, unix.EACCES) {
			t.Errorf("%s: %v, want permission denied", name, err)
		}
	}
}

func TestRestrictSelfLimitsTheThreadToTheScannerFiles(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	dir := t.TempDir()
	create := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	targets, err := os.Open(create("targets"))
	if err != nil {
		t.Fatal(err)
	}
	defer targets.Close()
	output, err := os.OpenFile(create("output.xml"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	private := create("edgewatch.db")
	pipeRead, pipeWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeRead.Close()
	defer pipeWrite.Close()
	targetsFD, outputFD := int(targets.Fd()), int(output.Fd())

	got := onRestrictedThread(t, profilePaths(Scanner, os.Getenv), []int{targetsFD, outputFD, int(pipeRead.Fd())}, func() map[string]error {
		return map[string]error{
			"read a system directory":     tryOpen("/usr", unix.O_RDONLY|unix.O_DIRECTORY),
			"read the inherited targets":  tryOpen(fmt.Sprintf("/proc/self/fd/%d", targetsFD), unix.O_RDONLY),
			"write the inherited output":  tryOpen(fmt.Sprintf("/proc/self/fd/%d", outputFD), unix.O_WRONLY|unix.O_TRUNC),
			"write the null device":       tryOpen("/dev/null", unix.O_WRONLY|unix.O_TRUNC),
			"write the inherited targets": tryOpen(fmt.Sprintf("/proc/self/fd/%d", targetsFD), unix.O_WRONLY),
			"read the inherited output":   tryOpen(fmt.Sprintf("/proc/self/fd/%d", outputFD), unix.O_RDONLY),
			"read a private file":         tryOpen(private, unix.O_RDONLY),
			"list a private directory":    tryOpen(dir, unix.O_RDONLY|unix.O_DIRECTORY),
			"create a private file":       tryOpen(filepath.Join(dir, "created"), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL),
		}
	})
	checkAccess(t, got,
		[]string{"read a system directory", "read the inherited targets", "write the inherited output", "write the null device"},
		[]string{"write the inherited targets", "read the inherited output", "read a private file", "list a private directory", "create a private file"})

	scratch := filepath.Join("/tmp", fmt.Sprintf("edgewatch-landlock-test-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.Remove(scratch) })
	got = onRestrictedThread(t, profilePaths(Scanner, os.Getenv), nil, func() map[string]error {
		return map[string]error{
			"create a temporary file":         tryOpen(scratch, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL),
			"create a file in /etc":           tryOpen("/etc/edgewatch-landlock-test", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL),
			"write a system file":             tryOpen("/etc/hosts", unix.O_WRONLY),
			"read the hosts file, if present": tryOpen("/etc/hosts", unix.O_RDONLY),
		}
	})
	if errors.Is(got["read the hosts file, if present"], unix.ENOENT) {
		delete(got, "read the hosts file, if present")
		got["write a system file"] = unix.EACCES
	}
	checkAccess(t, got, []string{"read the hosts file, if present"}, []string{"create a temporary file", "create a file in /etc", "write a system file"})
}

func TestNotifierPathsAddTheCertificateAuthoritiesOnly(t *testing.T) {
	t.Parallel()
	has := func(paths []landlockPath, path string) uint64 {
		for _, candidate := range paths {
			if candidate.path == path {
				return candidate.access
			}
		}
		return 0
	}
	environment := map[string]string{"SSL_CERT_FILE": "/run/secrets/ca.pem", "SSL_CERT_DIR": "/etc/corp-ca::/opt/ca"}
	notifier := profilePaths(Notifier, func(key string) string { return environment[key] })
	for _, path := range []string{"/run/secrets/ca.pem", "/etc/corp-ca", "/opt/ca"} {
		if has(notifier, path) != landlockRead {
			t.Errorf("notifier access to %s = %#x, want read", path, has(notifier, path))
		}
	}
	if has(notifier, "/tmp") != 0 || has(notifier, "/dev/tty") != 0 || has(notifier, "") != 0 {
		t.Fatalf("the notifier may open a scanner path: %+v", notifier)
	}
	scanner := profilePaths(Scanner, func(key string) string { return environment[key] })
	if has(scanner, "/tmp") != 0 || has(scanner, "/run/secrets/ca.pem") != 0 {
		t.Fatalf("scanner paths = %+v", scanner)
	}
	if has(scanner, "/dev/tty") == 0 {
		t.Fatalf("scanner paths do not include its terminal: %+v", scanner)
	}
	if has(profilePaths(Notifier, os.Getenv), "/tmp") != 0 {
		t.Fatal("the notifier may create temporary files")
	}

	// On a restricted thread, the notifier reads the certificate file its
	// environment names and nothing else beside it, and creates no file,
	// not even in /tmp.
	requireLandlock(t)
	dir := t.TempDir()
	certificate, other := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "edgewatch.db")
	for _, path := range []string{certificate, other} {
		if err := os.WriteFile(path, []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scratch := filepath.Join("/tmp", fmt.Sprintf("edgewatch-notifier-test-%d", os.Getpid()))
	t.Cleanup(func() { _ = os.Remove(scratch) })
	paths := profilePaths(Notifier, func(key string) string {
		if key == "SSL_CERT_FILE" {
			return certificate
		}
		return ""
	})
	got := onRestrictedThread(t, paths, nil, func() map[string]error {
		return map[string]error{
			"read the certificate file": tryOpen(certificate, unix.O_RDONLY),
			"read a file beside it":     tryOpen(other, unix.O_RDONLY),
			"create a temporary file":   tryOpen(scratch, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL),
			"write the null device":     tryOpen("/dev/null", unix.O_WRONLY),
		}
	})
	checkAccess(t, got, []string{"read the certificate file", "write the null device"}, []string{"read a file beside it", "create a temporary file"})
}

func TestRulesReportWhatCannotBeAllowed(t *testing.T) {
	t.Parallel()
	abi := requireLandlock(t)
	ruleset, err := createRuleset(abi)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(ruleset)
	file, err := os.OpenFile(filepath.Join(t.TempDir(), "both"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	pipeRead, pipeWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeRead.Close()
	defer pipeWrite.Close()
	handled := handledAccess(abi)
	if err := addDescriptorRule(ruleset, int(file.Fd()), handled); err != nil {
		t.Fatalf("a read-write descriptor: %v", err)
	}
	if err := addRule(ruleset, int(pipeWrite.Fd()), handled); err != nil {
		t.Fatalf("a pipe takes no rule, but adding it failed: %v", err)
	}
	if err := addRule(ruleset, int(file.Fd()), unix.LANDLOCK_ACCESS_FS_MAKE_DIR); err != nil {
		t.Fatalf("a file without file rights takes no rule, but adding it failed: %v", err)
	}
	if err := addPathRule(ruleset, filepath.Join(t.TempDir(), "missing"), landlockRead); err != nil {
		t.Fatalf("a missing path = %v, want it skipped", err)
	}
	if err := addPathRule(ruleset, "/"+strings.Repeat("x", 300), landlockRead); err == nil || !strings.Contains(err.Error(), "for the Landlock ruleset") {
		t.Fatalf("an unopenable path = %v", err)
	}
	if err := addPathRule(-1, "/usr", landlockRead); err == nil || !strings.Contains(err.Error(), "allow /usr") {
		t.Fatalf("a rule for a closed ruleset = %v", err)
	}
	if err := addDescriptorRule(-1, int(file.Fd()), handled); err == nil || !strings.Contains(err.Error(), "allow inherited descriptor") {
		t.Fatalf("a descriptor rule for a closed ruleset = %v", err)
	}
	// A descriptor number that was closed could be reused by a parallel
	// test; -1 is never open.
	const closedFD = -1
	if err := addDescriptorRule(ruleset, closedFD, handled); err == nil || !strings.Contains(err.Error(), "inherited descriptor -1") {
		t.Fatalf("a closed descriptor = %v", err)
	}
	if err := addRule(ruleset, closedFD, landlockRead); err == nil {
		t.Fatal("a rule for a closed descriptor was added")
	}
	missing := onRestrictedThread(t, nil, []int{closedFD}, func() map[string]error { return nil })
	if err := missing["restrict"]; err == nil || !strings.Contains(err.Error(), "inherited descriptor") {
		t.Fatalf("restricting with a closed inherited descriptor = %v", err)
	}
	unopenable := onRestrictedThread(t, []landlockPath{{"/" + strings.Repeat("x", 300), landlockRead}}, nil, func() map[string]error { return nil })
	if err := unopenable["restrict"]; err == nil {
		t.Fatal("restricting with an unopenable path succeeded")
	}
}

func TestAddRuleRejectsDescriptorOutsideLandlockRange(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("an int cannot represent a descriptor above MaxInt32 on this architecture")
	}
	fd := int(uint64(1) << 31)
	if err := addRule(-1, fd, landlockRead); err == nil || !strings.Contains(err.Error(), "outside the Landlock parent fd range") {
		t.Fatalf("addRule with descriptor %d = %v, want an explicit range error", fd, err)
	}
}

func TestSandboxExecRestrictsTheScannerProcess(t *testing.T) {
	t.Parallel()
	abi := requireLandlock(t)
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	policy := (*Policy)(nil).WithLandlock(helper, abi)
	private, err := filepath.Abs("sandbox.go")
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.OpenFile(filepath.Join(t.TempDir(), "output"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	run := func(script string) (string, error) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", script)
		path, err := policy.InheritFile(cmd, output, Write)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Env = []string{"PATH=/usr/bin:/bin", "OUTPUT=" + path, "PRIVATE=" + private}
		policy.Confine(cmd)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	if _, err := run(`echo restricted > "$OUTPUT" && cat /dev/null`); err != nil {
		t.Fatalf("an allowed scanner action failed: %v", err)
	}
	if data, err := os.ReadFile(output.Name()); err != nil || string(data) != "restricted\n" {
		t.Fatalf("inherited output = %q, %v", data, err)
	}
	for name, script := range map[string]string{
		"read a private file":      `cat "$PRIVATE"`,
		"list a private directory": `ls "$(dirname "$PRIVATE")"`,
		"create a temporary file":  `mktemp`,
	} {
		_, err := run(script)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Errorf("%s: %v, want permission denied", name, err)
		}
	}

	// sandbox-exec makes the out-of-memory killer prefer a scanner and bounds
	// its descriptors before it restricts the process.
	limits, err := run(`cat /proc/self/oom_score_adj; ulimit -Hn; ulimit -Sn`)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(limits)
	if len(fields) != 3 || fields[0] != strconv.Itoa(ScannerOOMScoreAdj) {
		t.Fatalf("restricted scanner limits = %q, want oom_score_adj %d", limits, ScannerOOMScoreAdj)
	}
	for _, field := range fields[1:] {
		if value, err := strconv.Atoi(field); err != nil || value > ScannerMaxOpenFiles {
			t.Fatalf("restricted scanner open file limits = %q, want at most %d", limits, ScannerMaxOpenFiles)
		}
	}
}

// sandbox-exec makes the out-of-memory killer prefer a notification process to
// the daemon as well.
func TestSandboxExecPrefersTheNotificationProcessWhenMemoryRunsOut(t *testing.T) {
	t.Parallel()
	abi := requireLandlock(t)
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/cat", "/proc/self/oom_score_adj")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	policy := &Policy{profile: Notifier}
	policy.WithLandlock(helper, abi).Confine(cmd)
	restricted, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, restricted)
	}
	if got := strings.TrimSpace(string(restricted)); got != strconv.Itoa(NotifierOOMScoreAdj) {
		t.Fatalf("oom_score_adj of a restricted notification process = %q, want %d", got, NotifierOOMScoreAdj)
	}
}

func TestSandboxExecCapsScannerFileSize(t *testing.T) {
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const limit = uint64(16<<20 + 1)
	abi, abiErr := landlockVersion()
	tests := []struct {
		name   string
		policy *Policy
		want   string
	}{
		{name: "identity-only resource helper", policy: &Policy{profile: Scanner, temporaryHelper: helper}, want: "--resource-only"},
	}
	if abiErr == nil {
		tests = append(tests, struct {
			name   string
			policy *Policy
			want   string
		}{name: "Landlock helper", policy: (*Policy)(nil).WithLandlock(helper, abi), want: "--profile scanner"})
	}
	if len(tests) == 1 {
		t.Logf("Landlock unavailable; checking the identity-only helper path: %v", abiErr)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "output.xml")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			output, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()
			cmd := exec.Command("/bin/sh", "-c", `awk '/^Max file size/{print $4, $5}' /proc/self/limits; head -c 33554432 /dev/zero > "$1"`, "sh", "/dev/fd/3")
			childPath, err := test.policy.InheritFile(cmd, output, Write)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Args[len(cmd.Args)-1] = childPath
			if !test.policy.ConfineWithFileSizeLimit(cmd, limit) {
				t.Fatal("scanner helper did not apply the file-size limit")
			}
			if !strings.Contains(strings.Join(cmd.Args, " "), test.want) {
				t.Fatalf("helper arguments %q do not contain %q", cmd.Args, test.want)
			}
			result, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("scanner writer succeeded beyond the limit; output %q", result)
			}
			if !strings.Contains(string(result), "16777217 16777217") {
				t.Fatalf("scanner Max file size = %q, want 16777217/16777217", result)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != int64(limit) {
				t.Fatalf("scanner output file size = %d, want exact limit %d", info.Size(), limit)
			}
		})
	}
}

func TestRunConfinedStartsTheProgramRestricted(t *testing.T) {
	t.Parallel()
	abi := requireLandlock(t)
	helper, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	policy := (*Policy)(nil).WithLandlock(helper, abi)
	if err := runConfined(policy, []string{"/bin/sh", "-c", "exit 0"}, nil); err != nil {
		t.Fatalf("a scanner that starts restricted = %v", err)
	}
	if err := runConfined(policy, []string{filepath.Join(t.TempDir(), "naabu"), "-version"}, nil); err != nil {
		t.Fatalf("a scanner that is not installed = %v, want it skipped", err)
	}
	err = runConfined(policy, []string{"/bin/sh", "-c", "echo first >&2; echo cannot open libpcap >&2; exit 3"}, nil)
	if err == nil || err.Error() != "exit status 3: cannot open libpcap" {
		t.Fatalf("a scanner that fails restricted = %v, want its last diagnostic line", err)
	}
	if err := runConfined(policy, []string{"/bin/sh", "-c", "exit 4"}, nil); err == nil || err.Error() != "exit status 4" {
		t.Fatalf("a silent failure = %v", err)
	}
}

func TestSandboxExecReportsAProgramThatCannotStart(t *testing.T) {
	t.Parallel()
	requireLandlock(t)
	results := make(chan error, 1)
	go func() {
		// sandbox-exec locks and restricts this goroutine's thread, which
		// then ends with the goroutine.
		results <- execLandlocked([]string{"--profile", "scanner", "--files", "0", "--", filepath.Join(os.TempDir(), "edgewatch-missing-scanner")})
	}()
	if err := <-results; !errors.Is(err, unix.ENOENT) || !strings.Contains(err.Error(), "sandbox-exec: execute") {
		t.Fatalf("missing program = %v", err)
	}
}

func TestBoundedBufferKeepsTheFirstBytes(t *testing.T) {
	t.Parallel()
	cancellations := 0
	buffer := &boundedBuffer{limit: 4, onExceeded: func() { cancellations++ }}
	if n, err := buffer.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatalf("write = %d, %v", n, err)
	}
	if n, err := buffer.Write([]byte("defg")); n != 4 || err != nil || buffer.String() != "abcd" {
		t.Fatalf("write past the limit = %d, %v, %q", n, err, buffer.String())
	}
	if n, err := buffer.Write([]byte("h")); n != 1 || err != nil || !buffer.exceeded || cancellations != 1 {
		t.Fatalf("write after the limit = %d, %v, exceeded=%t cancellations=%d; want one cancellation", n, err, buffer.exceeded, cancellations)
	}
	exactLimitCancellations := 0
	exactLimit := &boundedBuffer{limit: 3, onExceeded: func() { exactLimitCancellations++ }}
	if n, err := exactLimit.Write([]byte("abc")); n != 3 || err != nil || exactLimit.exceeded {
		t.Fatalf("write exactly to the limit = %d, %v, exceeded=%t", n, err, exactLimit.exceeded)
	}
	if n, err := exactLimit.Write([]byte("d")); n != 1 || err != nil || !exactLimit.exceeded || exactLimitCancellations != 1 {
		t.Fatalf("write after exact limit = %d, %v, exceeded=%t cancellations=%d; want one cancellation", n, err, exactLimit.exceeded, exactLimitCancellations)
	}
	if lastLine("") != "" || lastLine("one\ntwo\n") != "two" {
		t.Fatal("lastLine")
	}
}
