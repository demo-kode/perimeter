package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

func main() {
	if err := command(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func command() error {
	if len(os.Args) != 2 {
		return errors.New("expected login, verify, logout, local, cloud or worker")
	}
	name, lockPath := "perimeter", "/etc/perimeter-review/lock"
	if os.Args[1] == "local" || os.Args[1] == "cloud" {
		name, lockPath = "perisense", "/var/run/perimeter-review/public/lock"
	}
	u, err := user.Lookup(name)
	if err != nil {
		return errors.New("perimeter account unavailable")
	}
	uid, e1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, e2 := strconv.ParseUint(u.Gid, 10, 32)
	if e1 != nil || e2 != nil || uid == 0 || gid == 0 {
		return errState
	}
	// Interactive SSH commands use the same non-root account as procd.
	if os.Geteuid() == 0 {
		cmd := exec.Command("/usr/bin/perimeter-review", os.Args[1])
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	if os.Geteuid() != int(uid) {
		return errState
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return errState
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("stop perimeter-review before managing the account")
	}
	switch os.Args[1] {
	case "login":
		if err := login(); err != nil {
			return err
		}
		fmt.Println("Signed in. Run verify to authorize a synthetic review using your ChatGPT plan.")
	case "logout":
		return logout()
	case "verify":
		note, err := attempt(summary{[2]uint64{15, 20}, [2]uint64{380, 40}, [2]uint64{180, 8}}, true)
		if err != nil {
			return err
		}
		fmt.Println("Synthetic review completed using ChatGPT plan:", note)
	case "worker":
		work()
	case "local", "cloud":
		run(os.Args[1] == "cloud")
	default:
		return errors.New("unknown command")
	}
	return nil
}
