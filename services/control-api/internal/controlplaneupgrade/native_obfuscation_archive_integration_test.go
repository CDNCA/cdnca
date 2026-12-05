//go:build integration && !windows

package controlplaneupgrade

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Real published and candidate archives stay outside the source tree. Only
// independently provisioned public trust is read; no signing input is needed.
func TestNativeObfuscationRealSignedReleases(t *testing.T) {
	base := os.Getenv("NATIVE_OBFUSCATION_BASE_ARCHIVE")
	next := os.Getenv("NATIVE_OBFUSCATION_NEXT_ARCHIVE")
	trust := os.Getenv("NATIVE_OBFUSCATION_ARTIFACT_TRUST")
	if base == "" && next == "" && trust == "" {
		t.Skip("set NATIVE_OBFUSCATION_{BASE_ARCHIVE,NEXT_ARCHIVE,ARTIFACT_TRUST}")
	}
	if base == "" || next == "" || trust == "" {
		t.Fatal("all real archive and public trust inputs are required")
	}
	encoded, err := os.ReadFile(trust)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := DecodeNativeArtifactTrust(encoded)
	if err != nil {
		t.Fatal(err)
	}
	current, _ := nativeRealSignedRelease(t, base, keys)
	candidate, artifact := nativeRealSignedRelease(t, next, keys)
	t.Logf("real signed releases %s/%s -> %s/%s; files %d -> %d", current.Version, current.Source.Commit,
		candidate.Version, candidate.Source.Commit, len(current.Files), len(candidate.Files))
	if reason := nativeLocalLineageReason(current, candidate); reason != "" {
		t.Fatalf("real signed local upgrade rejected: %s", reason)
	}
	if reason := nativeLineageReason(current, candidate); reason != "previous_commit_mismatch" {
		t.Fatalf("baseline must retain strict console lineage: %s", reason)
	}
	if nativeFile(candidate, "evidence/obfuscation.json").SHA256 == "" {
		t.Fatal("candidate must contain signed obfuscation evidence")
	}
	t.Run("tampered signed evidence", func(t *testing.T) {
		input, err := os.Open(next)
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		filename := filepath.Join(t.TempDir(), "tampered.tar")
		output, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		if _, err := io.Copy(output, input); err != nil {
			t.Fatal(err)
		}
		if _, err := output.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		reader := tar.NewReader(output)
		for {
			header, err := reader.Next()
			if err != nil {
				t.Fatal(err)
			}
			if header.Name != "evidence/obfuscation.json" {
				continue
			}
			offset, err := output.Seek(0, io.SeekCurrent)
			if err != nil {
				t.Fatal(err)
			}
			var value [1]byte
			if _, err := output.ReadAt(value[:], offset); err != nil {
				t.Fatal(err)
			}
			value[0] ^= 1
			if _, err := output.WriteAt(value[:], offset); err != nil {
				t.Fatal(err)
			}
			break
		}
		if _, err := output.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, output); err != nil {
			t.Fatal(err)
		}
		// Match the changed outer digest so rejection proves that the signed
		// per-file checksum still protects the newly owned evidence path.
		artifact.Digest = hex.EncodeToString(digest.Sum(nil))
		if _, err := ValidateSignedNativeReleaseArchive(filename, artifact, candidate.Platform, keys); err == nil {
			t.Fatal("changed evidence accepted under the original signed manifest")
		}
	})
}

func nativeRealSignedRelease(t *testing.T, filename string, keys map[string]ed25519.PublicKey) (NativeManifest, Artifact) {
	t.Helper()
	file, err := os.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(file)
	header, err := reader.Next()
	if err != nil || header.Name != NativeManifestFilename || header.Size > nativeManifestLimit {
		t.Fatalf("missing first manifest: %v", err)
	}
	var manifest NativeManifest
	if err := json.NewDecoder(reader).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	artifact := Artifact{Version: manifest.Version, Digest: hex.EncodeToString(digest.Sum(nil)), Size: info.Size()}
	verified, err := ValidateSignedNativeReleaseArchive(filename, artifact, manifest.Platform, keys)
	if err != nil {
		t.Fatal(err)
	}
	return verified, artifact
}
