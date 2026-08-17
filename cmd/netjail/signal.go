package main

import (
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

// waitForInterrupt blocks until the user presses Ctrl-C. `netjail logs` uses it to end
// a live tail quietly rather than with an error.
func waitForInterrupt() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}

// uintptrOf is the one place unsafe.Pointer is used in this binary, for the
// TIOCGWINSZ ioctl that reports the terminal width.
func uintptrOf(v any) uintptr {
	switch p := v.(type) {
	case *struct {
		rows, cols, xpix, ypix uint16
	}:
		return uintptr(unsafe.Pointer(p))
	}
	return 0
}
