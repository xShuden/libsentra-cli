//go:build !linux && !darwin && !windows

package cli

import (
	"bufio"
	"io"
	"strings"
)

func readSecretLine(r io.Reader, _ io.Writer) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
