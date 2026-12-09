// Command emubox adapts a Docker-contained emulator to replay's child protocol.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	containerSocket = "/sock/emu.sock"
	listeningPrefix = "google-cloud-emulator listening on "
	controlTimeout  = 2 * time.Second
)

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
	if flags.Parse(args) != nil || *addr != "127.0.0.1:0" || *image == "" || strings.HasPrefix(*image, "-") ||
		!filepath.IsAbs(*binaryDir) || strings.ContainsAny(*binaryDir, ":,") {
		return errors.New("invalid wrapper arguments")
	}

	sockets, err := os.MkdirTemp("", "s-")
	if err != nil {
		return errors.New("cannot create emulator socket directory")
	}
	defer func() { err = errors.Join(err, os.RemoveAll(sockets)) }()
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
	name := "ticket-emu-" + strings.ToLower(rand.Text())
	// Arm removal before asking Docker to create the container.
	defer func() {
		if !dockerControl("rm", "-fv", name) && err == nil {
			err = errors.New("cannot remove emulator container")
		}
	}()
	if !dockerControl(createArgs(name, *image, *binaryDir, sockets, uid, gid, flags.Args())...) {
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
	cmd := exec.CommandContext(ctx, "docker", "start", "--attach", name)
	cmd.Stdout = writer
	err = cmd.Start()
	writer.Close()
	if err != nil {
		return errors.New("cannot start emulator container")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardListening(output, stdout, filepath.Join(sockets, "emu.sock"))
	}()
	err = cmd.Wait()
	if ctx.Err() != nil {
		// Forward SIGTERM to the container, with a bounded grace period.
		dockerControl("stop", "--signal", "SIGTERM", "--time", "1", name)
		err = nil
	}
	<-done
	if err != nil {
		return errors.New("emulator container exited unsuccessfully")
	}
	return nil
}

func dockerControl(args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "docker", args...).Run() == nil
}

func createArgs(name, image, binaries, sockets string, uid, gid int, args []string) []string {
	return append([]string{
		"create", "--name", name, "--pull", "never", "--network", "none", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "1024", "--memory", "4g",
		"--log-driver", "none", "--user", strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
		"-v", binaries + ":/product:ro", "-v", sockets + ":/sock:rw",
		"--entrypoint", "/product/emulator", image, "-addr", "unix:" + containerSocket,
	}, args...)
}

func forwardListening(input io.Reader, output io.Writer, hostSocket string) {
	reader := bufio.NewReader(input)
	partial := false
	for {
		line, more, err := reader.ReadLine()
		if err != nil {
			return
		}
		if !partial && !more && string(line) == listeningPrefix+"unix:"+containerSocket {
			fmt.Fprintln(output, listeningPrefix+"unix:"+hostSocket)
			io.Copy(io.Discard, reader)
			return
		}
		partial = more
	}
}
