//go:build windows

package agentconnector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxPasswordFileSize allows a 1024-byte password plus CRLF.
const maxPasswordFileSize = 1026

var (
	errPasswordFileNotRegular = errors.New("password file must be a regular file")
	errPasswordFileTooLarge   = errors.New("password file is too large")
	errPasswordFileShared     = errors.New(
		"password file must be owned by and accessible only to the current user, SYSTEM and Administrators")
)

// ReadPasswordFile reads a regular password file whose owner and DACL grant
// access only to the current user, SYSTEM and Administrators. Windows has no
// Unix permission bits: Go reports 0666 for any writable file, so the check
// reads the security descriptor of the opened handle instead.
func ReadPasswordFile(path string) ([]byte, error) {
	// Stat before opening, so that a device or pipe is not opened at all.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errPasswordFileNotRegular
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	// The checks below apply to the opened object, which is also the one read.
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("password file changed while it was opened")
	}
	if opened.Size() > maxPasswordFileSize {
		return nil, errPasswordFileTooLarge
	}
	if err := checkPasswordFileHandle(windows.Handle(file.Fd())); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPasswordFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPasswordFileSize {
		return nil, errPasswordFileTooLarge
	}
	return data, nil
}

func checkPasswordFileHandle(handle windows.Handle) error {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read password file security: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current user: %w", err)
	}
	return checkPasswordFileSecurity(descriptor, user.User.Sid)
}

// checkPasswordFileSecurity accepts a descriptor only when its owner is
// trusted and every ACE that may grant access names a trusted principal.
// Trusted principals are the current user, SYSTEM and Administrators, like
// the file owner and root on Unix. Deny ACEs only remove access and are
// ignored; any other ACE type is rejected rather than interpreted.
func checkPasswordFileSecurity(descriptor *windows.SECURITY_DESCRIPTOR, user *windows.SID) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	administrators, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user) || sid.Equals(system) || sid.Equals(administrators))
	}

	// An owner can always rewrite the DACL.
	owner, _, err := descriptor.Owner()
	if err != nil || !trusted(owner) {
		return errPasswordFileShared
	}
	// A missing or NULL DACL grants everyone full access.
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return errPasswordFileShared
	}
	for index := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			return fmt.Errorf("read password file ACE: %w", err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Mask != 0 && !trusted(sid) {
				return errPasswordFileShared
			}
		default:
			return errPasswordFileShared
		}
	}
	return nil
}
