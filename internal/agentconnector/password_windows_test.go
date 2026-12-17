package agentconnector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestReadPasswordFileWindowsAcceptsOwnerSystemAndAdministrators(t *testing.T) {
	user := currentUserSIDString(t)
	for name, dacl := range map[string]string{
		"owner only":                    "D:P(A;;FA;;;" + user + ")",
		"owner, SYSTEM, Administrators": "D:P(A;;FA;;;" + user + ")(A;;FA;;;SY)(A;;FA;;;BA)",
		"deny for Guests is harmless":   "D:P(D;;FA;;;BG)(A;;FR;;;" + user + ")",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeWindowsPasswordFile(t, "synthetic-password\n", dacl)

			got, err := ReadPasswordFile(path)

			require.NoError(t, err)
			require.Equal(t, []byte("synthetic-password\n"), got)
		})
	}
}

func TestReadPasswordFileWindowsRejectsAccessForOtherPrincipals(t *testing.T) {
	user := currentUserSIDString(t)
	for name, dacl := range map[string]string{
		"Everyone read":           "D:P(A;;FA;;;" + user + ")(A;;FR;;;WD)",
		"Users read":              "D:P(A;;FA;;;" + user + ")(A;;FR;;;BU)",
		"Authenticated Users":     "D:P(A;;FA;;;" + user + ")(A;;FR;;;AU)",
		"another local group":     "D:P(A;;FA;;;" + user + ")(A;;FW;;;BG)",
		"Everyone read attribute": "D:P(A;;FA;;;" + user + ")(A;;0x80;;;WD)",
		"owner rights SID":        "D:P(A;;FA;;;" + user + ")(A;;FR;;;OW)",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeWindowsPasswordFile(t, "synthetic-password\n", dacl)

			got, err := ReadPasswordFile(path)

			require.ErrorContains(t, err, "password file")
			require.Nil(t, got)
		})
	}
}

func TestReadPasswordFileWindowsRejectsNullDACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-password")
	require.NoError(t, os.WriteFile(path, []byte("synthetic-password\n"), 0o600))
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil))

	got, err := ReadPasswordFile(path)

	require.ErrorContains(t, err, "password file")
	require.Nil(t, got)
}

func TestReadPasswordFileWindowsRejectsNonRegularAndOversizedFiles(t *testing.T) {
	user := currentUserSIDString(t)
	directory := t.TempDir()
	setWindowsDACL(t, directory, "D:P(A;OICI;FA;;;"+user+")")
	oversized := writeWindowsPasswordFile(t, strings.Repeat("x", 1027), "D:P(A;;FA;;;"+user+")")

	for name, path := range map[string]string{
		"directory":  directory,
		"NUL device": "NUL",
		"oversized":  oversized,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ReadPasswordFile(path)

			require.ErrorContains(t, err, "password file")
			require.Nil(t, got)
		})
	}
}

func writeWindowsPasswordFile(t *testing.T, content, dacl string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-password")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	setWindowsDACL(t, path, dacl)
	return path
}

func setWindowsDACL(t *testing.T, path, sddl string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	dacl, _, err := descriptor.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

func currentUserSIDString(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	return user.User.Sid.String()
}
