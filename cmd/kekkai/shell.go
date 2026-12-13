package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/platform/tty"
)

// shell runs a program on a terminal inside a running sandbox and makes this command's own
// terminal that terminal: keys go in untouched, what the program draws comes out, and the
// window's size follows. It returns the program's exit code. When this command is hung up on
// (its window closed, its ssh connection lost) so is the program; what the program left in a
// session of its own, such as tmux, stays in the sandbox to come back to.
func shell(e env, id core.ID, argv []string) (int, error) {
	req := core.TerminalRequest{Argv: argv, Term: os.Getenv("TERM")}
	input := int(os.Stdin.Fd())
	if rows, cols, ok := tty.Size(input); ok {
		req.Rows, req.Cols = rows, cols
	}
	terminal, err := guestrpc.New(e.host.Dial).Terminal(context.Background(), id, req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = terminal.Close() }()
	signals := make(chan os.Signal, 1) // caught before the terminal is changed, so none finds it changed and unwatched
	signal.Notify(signals, syscall.SIGWINCH, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	restore := tty.Raw(input)
	defer restore()
	go func() {
		for sent := range signals {
			if sent != syscall.SIGWINCH { // told to end from outside: the terminal is left as it was found
				restore()
				os.Exit(128 + int(sent.(syscall.Signal)))
			}
			if rows, cols, ok := tty.Size(input); ok {
				_ = terminal.Resize(rows, cols)
			}
		}
	}()
	// Input that ends (a pipe, a file) is not an end for the program: a terminal has none, and
	// the program ends when it chooses to.
	go func() { _, _ = io.Copy(terminal, os.Stdin) }()
	if _, err := io.Copy(os.Stdout, terminal); err != nil {
		return 0, err
	}
	return terminal.Exit, nil
}
