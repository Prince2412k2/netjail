package policystore

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// watchDir reports the basenames of files changed inside dir.
//
// This is inotify used directly rather than through a library, for two reasons:
// it is about sixty lines, and it keeps the whole netns backend free of
// third-party dependencies, which matters most for the components that decide
// whether traffic is allowed.
//
// The returned channel delivers a basename per relevant event. Callers debounce;
// a single save commonly produces several events.
func watchDir(dir string) (<-chan string, func(), error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return nil, nil, fmt.Errorf("inotify_init1: %w", err)
	}

	// The mask covers every way a policy file can legitimately appear:
	//   CLOSE_WRITE  a direct in-place write finished
	//   MOVED_TO     an atomic save renamed a temporary file over the target
	//   CREATE       the file was created where none existed
	//   DELETE_SELF/MOVE_SELF  the directory itself went away, so we should stop
	//
	// MODIFY is deliberately excluded: it fires on every write() during a large
	// save, and CLOSE_WRITE already reports the same edit exactly once.
	const mask = syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_CREATE |
		syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF

	if _, err := syscall.InotifyAddWatch(fd, dir, mask); err != nil {
		syscall.Close(fd)
		return nil, nil, fmt.Errorf("inotify_add_watch(%s): %w", dir, err)
	}

	out := make(chan string, 16)
	// Wrapping the raw fd in an *os.File gives us a Close that unblocks the
	// blocking read in the goroutine below, which a bare syscall.Close does not
	// reliably do.
	f := os.NewFile(uintptr(fd), "inotify:"+dir)

	go func() {
		defer close(out)
		defer f.Close()

		buf := make([]byte, 4096)
		for {
			n, err := f.Read(buf)
			if err != nil {
				return // closed, or an unrecoverable read error
			}
			for off := 0; off+syscall.SizeofInotifyEvent <= n; {
				ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
				nameLen := int(ev.Len)
				start := off + syscall.SizeofInotifyEvent
				end := start + nameLen
				if end > n {
					break // truncated record; wait for the next read
				}

				name := string(trimNUL(buf[start:end]))
				off = end

				if ev.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0 {
					return // the directory we were watching is gone
				}
				if name == "" {
					continue
				}
				select {
				case out <- name:
				default:
					// A full buffer means a reload is already pending; dropping
					// the event changes nothing, because the reload that follows
					// reads whatever is on disk at that moment.
				}
			}
		}
	}()

	return out, func() { f.Close() }, nil
}

// trimNUL strips the NUL padding inotify appends to align each record.
func trimNUL(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}
