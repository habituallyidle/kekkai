package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
)

// connect joins this command's input and output to a TCP port on a running sandbox's loopback
// interface, byte for byte: what ssh's ProxyCommand, or any program that speaks over a pipe,
// needs to reach a server inside. With -start, a sandbox that is stopped or asleep is started
// first. With -wait, a port nothing listens on yet is tried again until the time is up, for a
// server that is still starting. It ends when the program inside closes the connection.
func connect(e env, id core.ID, args []string) (any, error) {
	flags := flag.NewFlagSet("connect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	start := flags.Bool("start", false, "")
	wait := flags.Duration("wait", 0, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 {
		return nil, fmt.Errorf("%w: connect ID [-start] [-wait DURATION] PORT", core.ErrInvalid)
	}
	port, err := strconv.Atoi(flags.Arg(0))
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: port must be 1..65535", core.ErrInvalid)
	}
	if *start {
		if err := e.locked(func(svc *app.Service) error { _, err := svc.Start(context.Background(), id); return err }); err != nil {
			return nil, err
		}
	}
	svc, err := e.service(false)
	if err != nil {
		return nil, err
	}
	if view, err := svc.Get(id); err != nil {
		return nil, err
	} else if view.Phase != "running" {
		return nil, core.ErrNotReady
	}
	guests, until := guestrpc.New(e.host.Dial), time.Now().Add(*wait)
	stream, err := guests.Forward(context.Background(), id, port)
	for errors.Is(err, core.ErrRefused) && time.Now().Before(until) {
		time.Sleep(200 * time.Millisecond)
		stream, err = guests.Forward(context.Background(), id, port)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()
	// Input that ends is not the end of the connection: the program inside ends it.
	go func() { _, _ = io.Copy(stream, os.Stdin) }()
	if _, err := io.Copy(os.Stdout, stream); err != nil {
		return nil, err
	}
	return exit(0), nil
}
