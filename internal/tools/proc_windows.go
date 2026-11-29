//go:build windows

package tools

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func configureProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
}

func killProcGroup(p *os.Process, sigName string) error {
	if p == nil {
		return os.ErrProcessDone
	}
	if sigName == "INT" {
		if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.Pid)); err == nil {
			return nil
		}
		if err := p.Signal(os.Interrupt); err == nil {
			return nil
		}
	}
	return terminateProcessTree(uint32(p.Pid), p)
}

type procHandle struct {
	handle  windows.Handle
	canWait bool
}

func openTermHandle(pid uint32) (procHandle, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err == nil {
		return procHandle{handle: h, canWait: true}, true
	}
	h, err = windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err == nil {
		return procHandle{handle: h, canWait: false}, true
	}
	return procHandle{}, false
}

func snapshotChildren() (map[uint32][]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	children := make(map[uint32][]uint32)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return children, nil
	}
	for {
		if pe.ProcessID != 0 && pe.ProcessID != pe.ParentProcessID {
			children[pe.ParentProcessID] = append(children[pe.ParentProcessID], pe.ProcessID)
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return children, nil
}

// terminateProcessTree kills rootProc and all descendant processes spawned
// beneath rootPID (such as children launched via cmd.exe /c), then waits
// briefly for their kernel handles to finish rundown so inherited pipes and
// working-directory locks are released before returning.
func terminateProcessTree(rootPID uint32, rootProc *os.Process) error {
	visited := map[uint32]bool{rootPID: true}
	var handles []procHandle

	if rh, ok := openTermHandle(rootPID); ok {
		handles = append(handles, rh)
	}

	collectDescendants := func(seeds []uint32) {
		children, err := snapshotChildren()
		if err != nil {
			return
		}
		queue := append([]uint32(nil), seeds...)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, childPID := range children[cur] {
				if visited[childPID] {
					continue
				}
				visited[childPID] = true
				queue = append(queue, childPID)
				if h, ok := openTermHandle(childPID); ok {
					handles = append(handles, h)
				}
			}
		}
	}

	collectDescendants([]uint32{rootPID})

	rootErr := rootProc.Kill()
	for _, ph := range handles {
		_ = windows.TerminateProcess(ph.handle, 1)
	}

	// Catch any grandchild spawned between the first snapshot and TerminateProcess.
	seeds := make([]uint32, 0, len(visited))
	for pid := range visited {
		seeds = append(seeds, pid)
	}
	prevCount := len(handles)
	collectDescendants(seeds)
	for _, ph := range handles[prevCount:] {
		_ = windows.TerminateProcess(ph.handle, 1)
	}

	for _, ph := range handles {
		if ph.canWait {
			_, _ = windows.WaitForSingleObject(ph.handle, 500)
		}
		_ = windows.CloseHandle(ph.handle)
	}

	if rootErr != nil && errors.Is(rootErr, os.ErrProcessDone) {
		// If descendants were still alive and got terminated, treat as success.
		if len(handles) > 1 {
			return nil
		}
		return os.ErrProcessDone
	}
	return rootErr
}
