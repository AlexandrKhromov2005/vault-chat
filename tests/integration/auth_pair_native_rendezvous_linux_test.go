//go:build linux

package integration

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Native test-only rendezvous. The trusted parent owns a fresh local mode0700
// directory. No arbitrary paths, real secrets, network or production call
// site. Only Linux host acceptance uses this transport. Hostile same-UID
// filesystem mutation and whole directory rollback are outside this fixture.
const (
	nativeProposalFile        = "proposal.json"
	nativeProvisionFile       = "provision.json"
	nativeOwnerArtifactsFile  = "owner.artifacts"
	nativeOwnerArtifactsLimit = 12 + 64*1024 + 64*1024 + 128*1024
	nativeControlFile         = "control.private"
	nativeControlClaim        = "control.claimed"
	nativeReadyFile           = "control.ready"
	nativePublishedFile       = "kp.published"
	nativeTakeReadyFile       = "take.ready"
	nativeOwnerPendingFile    = "owner.pending"
	nativePublishReadyFile    = "publish.ready"
	nativePublishDoneFile     = "publish.done"
	nativeReadReadyFile       = "read.ready"
	nativeAckReadyFile        = "ack.ready"
	nativeAckDoneFile         = "ack.done"
	nativeDoneFile            = "control.done"
)

var errNativeRendezvous = errors.New("synthetic native rendezvous unavailable")

type nativeRendezvous struct {
	fd  int
	uid uint32
}

func openNativeRendezvous(root string) (*nativeRendezvous, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errNativeRendezvous
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errNativeRendezvous
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		_ = unix.Close(fd)
		return nil, errNativeRendezvous
	}
	return &nativeRendezvous{fd: fd, uid: st.Uid}, nil
}
func (r *nativeRendezvous) close() { _ = unix.Close(r.fd) }
func nativePublicLimit(name string) int {
	switch name {
	case nativeProposalFile:
		return 512
	case nativeProvisionFile:
		return 8192
	case nativeOwnerArtifactsFile:
		return nativeOwnerArtifactsLimit
	default:
		return 0
	}
}
func (r *nativeRendezvous) writePublic(name string, body []byte) error {
	return r.writeOnce(name, body, nativePublicLimit(name))
}
func (r *nativeRendezvous) readPublic(name string) ([]byte, error) {
	return r.read(name, nativePublicLimit(name))
}

// The trusted fixture publishes pins only after both files are durable.
// This separate, bounded control stage contains no credential values.
func (r *nativeRendezvous) writeSignal(name string, body []byte) error {
	if name != nativeReadyFile && name != nativeDoneFile && name != nativePublishedFile && name != nativeTakeReadyFile && name != nativeOwnerPendingFile && name != nativePublishReadyFile && name != nativePublishDoneFile && name != nativeReadReadyFile && name != nativeAckReadyFile && name != nativeAckDoneFile {
		return errNativeRendezvous
	}
	return r.writeOnce(name, body, 512)
}
func (r *nativeRendezvous) readSignal(name string) ([]byte, error) {
	if name != nativeReadyFile && name != nativeDoneFile && name != nativePublishedFile && name != nativeTakeReadyFile && name != nativeOwnerPendingFile && name != nativePublishReadyFile && name != nativePublishDoneFile && name != nativeReadReadyFile && name != nativeAckReadyFile && name != nativeAckDoneFile {
		return nil, errNativeRendezvous
	}
	return r.read(name, 512)
}
func (r *nativeRendezvous) writePrivate(body []byte) error {
	var st unix.Stat_t
	if err := unix.Fstatat(r.fd, nativeControlClaim, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errNativeRendezvous
	}
	return r.writeOnce(nativeControlFile, body, 8192)
}

// Claim is an exclusive empty immutable-for-this-run tombstone. A crash or
// read failure after creating it burns this rendezvous; the parent must
// abandon the whole run, never delete the claim and retry old credentials.
func (r *nativeRendezvous) takePrivate() ([]byte, error) {
	fd, err := unix.Openat(r.fd, nativeControlClaim, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errNativeRendezvous
	}
	syncErr, closeErr := unix.Fsync(fd), unix.Close(fd)
	if syncErr != nil || closeErr != nil || unix.Fsync(r.fd) != nil {
		return nil, errNativeRendezvous
	}
	body, err := r.read(nativeControlFile, 8192)
	// The claim remains; remove only this fixed private file, never traverse links.
	unlinkErr := unix.Unlinkat(r.fd, nativeControlFile, 0)
	if err != nil || unlinkErr != nil || unix.Fsync(r.fd) != nil {
		clear(body)
		return nil, errNativeRendezvous
	}
	return body, nil
}

func (r *nativeRendezvous) writeOnce(name string, body []byte, limit int) error {
	if len(body) == 0 || len(body) > limit {
		return errNativeRendezvous
	}
	tmp := name + ".tmp-" + uuid.NewString()
	fd, err := unix.Openat(r.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errNativeRendezvous
	}
	defer func() { _ = unix.Unlinkat(r.fd, tmp, 0) }()
	file := os.NewFile(uintptr(fd), tmp)
	n, writeErr := file.Write(body)
	syncErr, closeErr := file.Sync(), file.Close()
	if writeErr != nil || n != len(body) || syncErr != nil || closeErr != nil {
		return errNativeRendezvous
	}
	// Link is atomic and never replaces an existing stage. No marker is
	// published until complete file data is synced. Parent signals completion
	// only after temp unlink/directory sync; readers require exactly one link.
	if unix.Linkat(r.fd, tmp, r.fd, name, 0) != nil || unix.Unlinkat(r.fd, tmp, 0) != nil || unix.Fsync(r.fd) != nil {
		return errNativeRendezvous
	}
	return nil
}
func (r *nativeRendezvous) read(name string, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errNativeRendezvous
	}
	fd, err := unix.Openat(r.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errNativeRendezvous
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != r.uid || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(limit) {
		return nil, errNativeRendezvous
	}
	body, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(body) != int(st.Size) || len(body) > limit {
		clear(body)
		return nil, errNativeRendezvous
	}
	return body, nil
}

func TestNativeRendezvousPublicAndPrivateOneTime(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	r, err := openNativeRendezvous(root)
	require.NoError(t, err)
	defer r.close()
	proposal := []byte(`{"synthetic":"proposal"}`)
	require.NoError(t, r.writePublic(nativeProposalFile, proposal))
	got, err := r.readPublic(nativeProposalFile)
	require.NoError(t, err)
	require.Equal(t, proposal, got)
	require.ErrorIs(t, r.writePublic(nativeProposalFile, []byte("replace")), errNativeRendezvous)
	require.ErrorIs(t, r.writePublic(nativeProvisionFile, make([]byte, 8193)), errNativeRendezvous)
	require.ErrorIs(t, r.writePublic(nativeOwnerArtifactsFile, make([]byte, nativeOwnerArtifactsLimit+1)), errNativeRendezvous)
	require.NoError(t, r.writePublic(nativeOwnerArtifactsFile, []byte{1, 2, 3}))
	artifact, err := r.readPublic(nativeOwnerArtifactsFile)
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2, 3}, artifact)
	require.ErrorIs(t, r.writePublic(nativeOwnerArtifactsFile, []byte{4}), errNativeRendezvous)
	require.ErrorIs(t, r.writePublic("../outside", proposal), errNativeRendezvous)
	require.ErrorIs(t, r.writeSignal(nativeOwnerPendingFile, make([]byte, 513)), errNativeRendezvous)
	pendingSignal := bytes.Repeat([]byte{1}, 512)
	require.NoError(t, r.writeSignal(nativeOwnerPendingFile, pendingSignal))
	got, err = r.readSignal(nativeOwnerPendingFile)
	require.NoError(t, err)
	require.Equal(t, pendingSignal, got)
	require.ErrorIs(t, r.writeSignal(nativeOwnerPendingFile, []byte{2}), errNativeRendezvous)
	require.ErrorIs(t, r.writeSignal(nativeReadReadyFile, make([]byte, 513)), errNativeRendezvous)
	readSignal := bytes.Repeat([]byte{2}, 512)
	require.NoError(t, r.writeSignal(nativeReadReadyFile, readSignal))
	got, err = r.readSignal(nativeReadReadyFile)
	require.NoError(t, err)
	require.Equal(t, readSignal, got)
	require.ErrorIs(t, r.writeSignal(nativeReadReadyFile, []byte{3}), errNativeRendezvous)
	private := []byte("synthetic-private-only")
	require.NoError(t, r.writePrivate(private))
	_, err = r.readPublic(nativeControlFile)
	require.ErrorIs(t, err, errNativeRendezvous)
	got, err = r.takePrivate()
	require.NoError(t, err)
	require.True(t, bytes.Equal(got, private))
	clear(got)
	_, err = r.takePrivate()
	require.ErrorIs(t, err, errNativeRendezvous)
	require.ErrorIs(t, r.writePrivate(private), errNativeRendezvous)
	_, err = os.Lstat(filepath.Join(root, nativeControlFile))
	require.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Lstat(filepath.Join(root, nativeControlClaim))
	require.NoError(t, err) // only the parent removes the whole run directory
}

func TestNativeRendezvousRejectsUnsafeFilesystem(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	r, err := openNativeRendezvous(root)
	require.NoError(t, err)
	defer r.close()
	other := t.TempDir()
	target := filepath.Join(other, "outside")
	require.NoError(t, os.WriteFile(target, []byte("synthetic"), 0600))
	require.NoError(t, os.Symlink(target, filepath.Join(root, nativeProposalFile)))
	_, err = r.readPublic(nativeProposalFile)
	require.ErrorIs(t, err, errNativeRendezvous)
	require.ErrorIs(t, r.writePublic(nativeProposalFile, []byte("x")), errNativeRendezvous)
	badMode := filepath.Join(root, nativeProvisionFile)
	require.NoError(t, os.WriteFile(badMode, []byte("x"), 0644))
	require.NoError(t, os.Chmod(badMode, 0644))
	_, err = r.readPublic(nativeProvisionFile)
	require.ErrorIs(t, err, errNativeRendezvous)
	alias := filepath.Join(other, "alias")
	require.NoError(t, os.Symlink(root, alias))
	_, err = openNativeRendezvous(alias)
	require.ErrorIs(t, err, errNativeRendezvous)
	require.NoError(t, os.Chmod(other, 0755))
	_, err = openNativeRendezvous(other)
	require.ErrorIs(t, err, errNativeRendezvous)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, []byte("synthetic"), got)
}

func TestNativeRendezvousMissingPrivateBurnsRun(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	r, err := openNativeRendezvous(root)
	require.NoError(t, err)
	defer r.close()
	_, err = r.takePrivate()
	require.ErrorIs(t, err, errNativeRendezvous)
	_, err = os.Lstat(filepath.Join(root, nativeControlClaim))
	require.NoError(t, err)
	require.ErrorIs(t, r.writePrivate([]byte("synthetic late private")), errNativeRendezvous)
	_, err = r.takePrivate()
	require.ErrorIs(t, err, errNativeRendezvous)
}
