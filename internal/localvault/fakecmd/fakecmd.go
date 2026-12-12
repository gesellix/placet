// Package fakecmd lets a test binary act as a fake secret command, so that
// tests of local vaults need no real password manager: TestMain calls
// Serve, and command lines in the tests start with Exe.
//
// Commands (arguments after the executable):
//
//	text <s>            print s, no newline
//	hex <hex>           print the decoded bytes
//	pass <want> <s>     read a line from stdin; if it is want, print s,
//	                    else fail with "wrong passphrase" on stderr
//	cat                 copy stdin to stdout
//	fail                print to stderr and stdout, exit 1
//	big <n>             print n bytes
//
// Every call appends its first two arguments to the file named by
// PLACET_FAKECMD_LOG, if set, so tests can see which commands ran.
package fakecmd

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	envMode = "PLACET_FAKECMD"
	envLog  = "PLACET_FAKECMD_LOG"
)

// Serve runs the fake command and exits when the test binary was started
// as one. Call it first in TestMain.
func Serve() {
	if os.Getenv(envMode) != "1" {
		return
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		return 2
	}
	if path := os.Getenv(envLog); path != "" {
		if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = fmt.Fprintln(f, strings.Join(args[:min(2, len(args))], " "))
			_ = f.Close()
		}
	}
	switch args[0] {
	case "text":
		fmt.Print(args[1])
	case "hex":
		b, err := hex.DecodeString(args[1])
		if err != nil {
			return 2
		}
		_, _ = os.Stdout.Write(b)
	case "pass":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSuffix(line, "\n") != args[1] {
			fmt.Fprintln(os.Stderr, "wrong passphrase")
			return 3
		}
		fmt.Print(args[2])
	case "cat":
		_, _ = io.Copy(os.Stdout, os.Stdin)
	case "fail":
		fmt.Fprintln(os.Stderr, "fake failure: no such entry")
		fmt.Print("LEAKED-STDOUT")
		return 1
	case "big":
		n, _ := strconv.Atoi(args[1])
		buf := make([]byte, 4096)
		for i := range buf {
			buf[i] = 'x'
		}
		for n > 0 {
			k := min(n, len(buf))
			if _, err := os.Stdout.Write(buf[:k]); err != nil {
				return 1
			}
			n -= k
		}
	default:
		return 2
	}
	return 0
}

// Setup makes the test binary usable as a fake command for the commands the
// test starts. It returns the quoted executable for command lines and the
// path of the call log.
func Setup(t *testing.T) (exe, logPath string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(t.TempDir(), "calls.log")
	t.Setenv(envMode, "1")
	t.Setenv(envLog, logPath)
	return "'" + self + "'", logPath
}

// Calls returns the logged calls, one "<command> <first argument>" each.
func Calls(t *testing.T, logPath string) []string {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}
