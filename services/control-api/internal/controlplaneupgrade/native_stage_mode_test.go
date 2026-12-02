package controlplaneupgrade

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The runner unit has UMask=0077: staged directories must still be 0755 so nginx (nobody) can read static/web.
func TestNativeStageFileDirectoriesIgnoreRunnerUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := t.TempDir()
	if err := nativeStageFile(root, "static/web/assets/app.js", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"static", "static/web", "static/web/assets"} {
		info, err := os.Stat(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o755 {
			t.Errorf("%s mode %o, want 755", dir, mode)
		}
	}
	info, err := os.Stat(filepath.Join(root, "static/web/assets/app.js"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode %v err %v, want 644", info.Mode().Perm(), err)
	}
}
