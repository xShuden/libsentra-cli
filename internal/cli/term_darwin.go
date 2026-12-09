//go:build darwin

package cli

import (
	"bufio"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

func readSecretLine(r io.Reader, stderr io.Writer) (string, error) {
	if f, ok := r.(*os.File); ok {
		var oldState syscall.Termios
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&oldState)))
		if errno == 0 {
			newState := oldState
			newState.Lflag &^= syscall.ECHO
			_, _, setErrno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCSETA), uintptr(unsafe.Pointer(&newState)))
			if setErrno == 0 {
				defer func() {
					_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCSETA), uintptr(unsafe.Pointer(&oldState)))
					if stderr != nil {
						_, _ = io.WriteString(stderr, "\n")
					}
				}()
			}
		}
	}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
