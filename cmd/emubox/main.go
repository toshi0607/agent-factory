// Command emubox adapts a Docker-contained emulator to replay's child protocol.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	containerSocket = "/sock/emu.sock"
	listeningPrefix = "google-cloud-emulator listening on "
	// labelKey marks every emulator container so checkpatch can sweep them.
	labelKey = "agent-factory.ticket-emu"
	// controlTimeout bounds create and inspect, which a signal also aborts.
	// Both together stay within replay's 30 s start limit for emubox, which
	// also covers docker start and the emulator's boot.
	controlTimeout = 10 * time.Second
	// Replay allows 5 s before SIGKILL. With coverage, stop and removal
	// share 3 s, collection gets up to 1 s, and 1 s remains for socket
	// cleanup. Without coverage, Docker gets the full 4 s.
	stopBudget       = 4 * time.Second
	collectionBudget = 1 * time.Second
	removalPoll      = 20 * time.Millisecond
)

var labelValue = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "emubox:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) (err error) {
	flags := flag.NewFlagSet("emubox", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	addr := flags.String("addr", "", "address argument supplied by replay")
	image := flags.String("image", "", "local Docker image")
	binaryDir := flags.String("binary-dir", "", "directory containing emulator")
	label := flags.String("label", "", "value of the container label "+labelKey)
	socketRoot := flags.String("socket-root", "", "parent of the per-run socket directory")
	var coverDir string
	flags.Func("cover-dir", "absolute host directory for Go coverage", func(value string) error {
		if !filepath.IsAbs(value) {
			return errors.New("expected an absolute coverage directory")
		}
		coverDir = value
		return nil
	})
	if flags.Parse(args) != nil || *addr != "127.0.0.1:0" || *image == "" || strings.HasPrefix(*image, "-") ||
		!filepath.IsAbs(*binaryDir) || strings.ContainsAny(*binaryDir, ":,") || !labelValue.MatchString(*label) ||
		(*socketRoot != "" && !filepath.IsAbs(*socketRoot)) {
		return errors.New("invalid wrapper arguments")
	}

	sockets, emulatorArgs, err := deliverySockets(*socketRoot, flags.Args())
	if err != nil {
		return err
	}
	if sockets == "" {
		sockets, err = os.MkdirTemp(*socketRoot, "s-")
		if err != nil {
			return errors.New("cannot create emulator socket directory")
		}
		defer func() { err = errors.Join(err, os.RemoveAll(sockets)) }()
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid = 65534
	}
	if gid == 0 {
		gid = 65534
	}
	if (uid != os.Getuid() || gid != os.Getgid()) && os.Chown(sockets, uid, gid) != nil {
		return errors.New("cannot set emulator socket directory owner")
	}
	if coverDir != "" {
		dir := filepath.Join(sockets, "cover")
		if os.Mkdir(dir, 0o700) != nil {
			return errors.New("cannot create emulator coverage directory")
		}
		if (uid != os.Getuid() || gid != os.Getgid()) && os.Chown(dir, uid, gid) != nil {
			return errors.New("cannot set emulator coverage directory owner")
		}
	}
	name := "ticket-emu-" + strings.ToLower(rand.Text())
	// Arm removal before asking Docker to create the container.
	dockerBudget := stopBudget
	if coverDir != "" {
		dockerBudget -= collectionBudget
	}
	var stopDeadline time.Time
	defer func() {
		if stopDeadline.IsZero() {
			stopDeadline = time.Now().Add(dockerBudget)
		}
		removeCtx, cancel := context.WithDeadline(context.Background(), stopDeadline)
		defer cancel()
		if !removeContainer(removeCtx, name) {
			if err == nil {
				err = errors.New("cannot remove emulator container")
			}
		} else if coverDir != "" {
			collectCtx, cancel := context.WithTimeout(context.Background(),
				min(collectionBudget, time.Until(stopDeadline.Add(collectionBudget))))
			defer cancel()
			collectCoverage(collectCtx, sockets, coverDir)
		}
	}()
	if !dockerControl(ctx, createArgs(name, *label, *image, *binaryDir, sockets, uid, gid, coverDir != "", emulatorArgs)...) {
		return errors.New("cannot create emulator container")
	}
	if ctx.Err() != nil {
		return nil
	}
	inspectCtx, cancel := context.WithTimeout(ctx, controlTimeout)
	mounts, inspectErr := exec.CommandContext(inspectCtx, "docker", "inspect", "--format", "{{len .Mounts}}", name).Output()
	cancel()
	if inspectErr != nil || strings.TrimSpace(string(mounts)) != "2" {
		return errors.New("emulator container must have exactly two mounts")
	}

	output, writer, err := os.Pipe()
	if err != nil {
		return errors.New("cannot open emulator output pipe")
	}
	defer output.Close()
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	cmd := exec.CommandContext(runCtx, "docker", "start", "--attach", name)
	cmd.Stdout = writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		return errors.New("cannot start emulator container")
	}

	done := make(chan error, 1)
	go func() {
		err := forwardListening(output, stdout, filepath.Join(sockets, "emu.sock"), checkSocket)
		if err != nil {
			cancelRun()
		}
		done <- err
	}()
	err = cmd.Wait()
	if ctx.Err() != nil {
		// Forward SIGTERM to the container; stop and removal share dockerBudget.
		stopDeadline = time.Now().Add(dockerBudget)
		stopCtx, cancel := context.WithDeadline(context.Background(), stopDeadline)
		exec.CommandContext(stopCtx, "docker", "stop", "--signal", "SIGTERM", "--time", "1", name).Run()
		cancel()
		err = nil
	}
	if socketErr := <-done; socketErr != nil {
		return socketErr
	}
	if err != nil {
		return errors.New("emulator container exited unsuccessfully")
	}
	return nil
}

// deliverySockets finds the directory that replay prepared for the emulator's
// admin and delivery sockets, and points those arguments at its mount. It
// returns "" when args name neither socket. The directory is mounted writable,
// so only a real directory directly inside the socket root is accepted. Replay
// removes it.
func deliverySockets(socketRoot string, args []string) (string, []string, error) {
	invalid := errors.New("invalid delivery socket arguments")
	names := map[string]string{"-admin": "admin.sock", "-dispatch-via": "recv.sock"}
	rewritten := slices.Clone(args)
	dir := ""
	found := 0
	for i := 0; i+1 < len(args); i++ {
		name, ok := names[args[i]]
		if !ok {
			continue
		}
		path, isUnix := strings.CutPrefix(args[i+1], "unix:")
		parent := filepath.Dir(path)
		if !isUnix || filepath.Base(path) != name || (dir != "" && dir != parent) || strings.ContainsAny(path, ":,") {
			return "", nil, invalid
		}
		dir = parent
		rewritten[i+1] = "unix:/sock/" + name
		delete(names, args[i])
		found++
		i++
	}
	if found == 0 {
		return "", rewritten, nil
	}
	info, err := os.Lstat(dir)
	if found != 2 || err != nil || !info.IsDir() || socketRoot == "" || filepath.Dir(dir) != filepath.Clean(socketRoot) {
		return "", nil, invalid
	}
	return dir, rewritten, nil
}

func dockerControl(ctx context.Context, args ...string) bool {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "docker", args...).Run() == nil
}

// removeContainer force-removes the container and reports whether it is gone.
// A failed removal can mean that --rm has already removed it or is still
// removing it, so wait until Docker no longer knows the name or ctx ends.
func removeContainer(ctx context.Context, name string) bool {
	for {
		if exec.CommandContext(ctx, "docker", "rm", "-fv", name).Run() == nil {
			return true
		}
		out, err := exec.CommandContext(ctx, "docker", "container", "inspect", "--format", "{{.Id}}", name).CombinedOutput()
		if ctx.Err() != nil {
			return false
		}
		if err != nil {
			// Unknown name: removed. Any other failure will not improve by waiting.
			return bytes.Contains(out, []byte("No such"))
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(removalPoll):
		}
	}
}

// checkSocket requires the announced path to be a Unix socket, not a symlink.
func checkSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != fs.ModeSocket {
		return errors.New("emulator socket is not a Unix socket")
	}
	return nil
}

func createArgs(name, label, image, binaries, sockets string, uid, gid int, coverage bool, args []string) []string {
	create := []string{
		"create", "--rm", "--name", name, "--label", labelKey + "=" + label,
		"--pull", "never", "--network", "none", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "1024", "--memory", "4g",
		"--log-driver", "none", "--user", strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
		"-v", binaries + ":/product:ro", "-v", sockets + ":/sock:rw",
	}
	if coverage {
		create = append(create, "-e", "GOCOVERDIR=/sock/cover")
	}
	create = append(create, "--entrypoint", "/product/emulator", image, "-addr", "unix:"+containerSocket)
	return append(create, args...)
}

// forwardListening announces hostSocket once the container reports its
// socket and check accepts the host path.
func forwardListening(input io.Reader, output io.Writer, hostSocket string, check func(string) error) error {
	reader := bufio.NewReader(input)
	partial := false
	for {
		line, more, err := reader.ReadLine()
		if err != nil {
			return nil
		}
		if !partial && !more && string(line) == listeningPrefix+"unix:"+containerSocket {
			if err := check(hostSocket); err != nil {
				return err
			}
			fmt.Fprintln(output, listeningPrefix+"unix:"+hostSocket)
			io.Copy(io.Discard, reader)
			return nil
		}
		partial = more
	}
}
