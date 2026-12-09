//go:build windows

package cli

import (
	"bufio"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const enableEchoInput uint32 = 0x0004

var (
	modKernel32        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = modKernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = modKernel32.NewProc("SetConsoleMode")
)

func readSecretLine(r io.Reader, stderr io.Writer) (string, error) {
	if f, ok := r.(*os.File); ok {
		var oldMode uint32
		r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&oldMode)))
		if r1 != 0 {
			newMode := oldMode &^ enableEchoInput
			r2, _, _ := procSetConsoleMode.Call(f.Fd(), uintptr(newMode))
			if r2 != 0 {
				defer func() {
					_, _, _ = procSetConsoleMode.Call(f.Fd(), uintptr(oldMode))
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
