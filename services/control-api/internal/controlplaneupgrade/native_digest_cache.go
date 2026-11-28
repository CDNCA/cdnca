//go:build !windows

package controlplaneupgrade

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// The runner publishes its status every 5 seconds, and each Probe used to
// re-read the whole current release: the ~230MB tar twice, every release file
// and the running binaries (runners stayed at high CPU, and a first status
// stayed unconfirmed for minutes). nativeDigestCache keeps
// such results in process memory, keyed by exact file identity. Any write,
// chmod, chown, rename or replacement changes the inode, mtime or ctime, so
// the next Probe verifies in full again. Only successful results are kept;
// failures and anything whose identity moved during the read are not.
type nativeDigestCache struct {
	mu       sync.Mutex
	files    map[nativeFileIdentity]string
	archives map[nativeArchiveKey]NativeManifest
	sources  map[nativeSourceKey]struct{}
	// settle: a file changed more recently than this is not remembered, since a
	// second write within the filesystem timestamp granularity could keep the
	// same identity.
	settle time.Duration
	// reads counts full (uncached) verifications.
	reads atomic.Int64
}

type nativeFileIdentity struct {
	dev, ino     uint64
	size         int64
	mtime, ctime int64
}

type nativeArchiveKey struct {
	file            nativeFileIdentity
	version, digest string
	size            int64
}

type nativeSourceKey struct {
	source NativeSource
	// tree fingerprints every path and identity under the Git directory.
	tree string
}

const nativeDigestCacheLimit = 1 << 17

func newNativeDigestCache() *nativeDigestCache {
	return &nativeDigestCache{files: map[nativeFileIdentity]string{}, archives: map[nativeArchiveKey]NativeManifest{},
		sources: map[nativeSourceKey]struct{}{}, settle: 2 * time.Second}
}

func nativeIdentity(info os.FileInfo) (nativeFileIdentity, bool) {
	stat, ok := infoSysStat(info)
	if !ok {
		return nativeFileIdentity{}, false
	}
	ctime, ok := nativeChangeTime(stat)
	return nativeFileIdentity{dev: uint64(stat.Dev), ino: uint64(stat.Ino), size: info.Size(),
		mtime: info.ModTime().UnixNano(), ctime: ctime}, ok
}

func (cache *nativeDigestCache) settled(identity nativeFileIdentity) bool {
	limit := time.Now().Add(-cache.settle).UnixNano()
	return identity.ctime < limit && identity.mtime < limit
}

func (cache *nativeDigestCache) remember(store func()) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.files)+len(cache.archives)+len(cache.sources) >= nativeDigestCacheLimit {
		clear(cache.files)
		clear(cache.archives)
		clear(cache.sources)
	}
	store()
}

// digest returns the SHA-256 of an opened file, reading at most maximum+1
// bytes. A nil cache always reads. A digest is remembered only when the file
// identity is settled, unchanged across the whole read, and (when expected is
// set) equal to expected.
func (cache *nativeDigestCache) digest(file *os.File, maximum int64, expected string) (string, int64, error) {
	var identity nativeFileIdentity
	known := false
	if cache != nil {
		if info, err := file.Stat(); err == nil {
			if digest, hit := cache.lookup(info); hit {
				return digest, info.Size(), nil
			}
			identity, known = nativeIdentity(info)
			// Judged before reading: any later write gets a later ctime.
			known = known && cache.settled(identity)
		}
		cache.reads.Add(1)
	}
	hasher := sha256.New()
	size, err := io.Copy(hasher, io.LimitReader(file, maximum+1))
	if err != nil {
		return "", 0, err
	}
	digest := fmt.Sprintf("%x", hasher.Sum(nil))
	if known && size == identity.size && (expected == "" || digest == expected) {
		if info, err := file.Stat(); err == nil {
			if after, ok := nativeIdentity(info); ok && after == identity {
				cache.remember(func() { cache.files[identity] = digest })
			}
		}
	}
	return digest, size, nil
}

// lookup returns the remembered digest of the file whose identity info is.
func (cache *nativeDigestCache) lookup(info os.FileInfo) (string, bool) {
	identity, known := nativeIdentity(info)
	if cache == nil || !known {
		return "", false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	digest, hit := cache.files[identity]
	return digest, hit
}

// archive returns the manifest of a successful validate() of filename for
// artifact, reusing it while the tar's identity is unchanged.
func (cache *nativeDigestCache) archive(filename string, artifact Artifact, validate func() (NativeManifest, error)) (NativeManifest, error) {
	if cache == nil {
		return validate()
	}
	identity, known := nativePathIdentity(filename)
	key := nativeArchiveKey{file: identity, version: artifact.Version, digest: artifact.Digest, size: artifact.Size}
	if known {
		cache.mu.Lock()
		manifest, hit := cache.archives[key]
		cache.mu.Unlock()
		if hit {
			manifest.Files = append([]NativeFile(nil), manifest.Files...)
			return manifest, nil
		}
	}
	settled := known && cache.settled(identity)
	cache.reads.Add(1)
	manifest, err := validate()
	if err == nil && settled {
		if after, ok := nativePathIdentity(filename); ok && after == identity {
			stored := manifest
			stored.Files = append([]NativeFile(nil), manifest.Files...)
			cache.remember(func() { cache.archives[key] = stored })
		}
	}
	return manifest, err
}

func nativePathIdentity(filename string) (nativeFileIdentity, bool) {
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() {
		return nativeFileIdentity{}, false
	}
	return nativeIdentity(info)
}

// source reuses a successful verify() of source against the Git directory
// while no entry under it was added, removed or changed.
func (cache *nativeDigestCache) source(directory string, source NativeSource, verify func() error) error {
	if cache == nil {
		return verify()
	}
	tree, known := cache.tree(directory)
	key := nativeSourceKey{source: source, tree: tree}
	if known {
		cache.mu.Lock()
		_, hit := cache.sources[key]
		cache.mu.Unlock()
		if hit {
			return nil
		}
	}
	cache.reads.Add(1)
	if err := verify(); err != nil {
		return err
	}
	if after, ok := cache.tree(directory); known && ok && after == tree {
		cache.remember(func() { cache.sources[key] = struct{}{} })
	}
	return nil
}

// tree fingerprints the path, mode and identity of every entry under
// directory; ok is false on any error or a not yet settled entry.
func (cache *nativeDigestCache) tree(directory string) (string, bool) {
	hasher := sha256.New()
	settled := true
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		identity, ok := nativeIdentity(info)
		if !ok {
			return fs.ErrInvalid
		}
		settled = settled && cache.settled(identity)
		_, err = fmt.Fprintf(hasher, "%q %o %+v\n", name, info.Mode(), identity)
		return err
	})
	return fmt.Sprintf("%x", hasher.Sum(nil)), err == nil && settled
}
