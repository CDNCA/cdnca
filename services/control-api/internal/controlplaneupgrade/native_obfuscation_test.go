//go:build !windows

package controlplaneupgrade

import "testing"

func TestNativeObfuscationEvidenceIsSingleOwnedFile(t *testing.T) {
	manifest := func(extra map[string][]byte) NativeManifest {
		value, files := nativeManifestFixture()
		for name, content := range extra {
			files[name] = content
		}
		value.Files = nativeFilesForTest(files)
		return value
	}
	plain := manifest(nil)
	withEvidence := manifest(map[string][]byte{"evidence/obfuscation.json": []byte(`{"schema":"cdnca.ce.obfuscation/v1"}`)})
	commercial := manifest(map[string][]byte{"evidence/commercial-build.json": []byte(`{"version":1}`)})
	for name, test := range map[string]struct {
		current, candidate NativeManifest
		accepted           bool
	}{
		"introduced": {plain, withEvidence, true},
		"updated": {withEvidence, manifest(map[string][]byte{
			"evidence/obfuscation.json": []byte(`{"schema":"cdnca.ce.obfuscation/v1","components":{}}`),
		}), true},
		"removed": {withEvidence, plain, false},
		"neighbor": {plain, manifest(map[string][]byte{
			"evidence/obfuscation.json.bak": []byte(`{}`),
		}), false},
		"nested neighbor": {plain, manifest(map[string][]byte{
			"evidence/obfuscation.json/extra": []byte(`{}`),
		}), false},
		"unknown evidence": {plain, manifest(map[string][]byte{
			"evidence/unknown.json": []byte(`{}`),
		}), false},
		"commercial evidence introduced": {plain, commercial, false},
		"commercial evidence unchanged":  {commercial, commercial, true},
		"commercial evidence changed": {commercial, manifest(map[string][]byte{
			"evidence/commercial-build.json": []byte(`{"version":2}`),
		}), false},
	} {
		t.Run(name, func(t *testing.T) {
			for mode, compatible := range map[string]func(NativeManifest, NativeManifest) bool{
				"plan": nativeCompatibleFiles, "local": nativeLocalCompatibleFiles,
			} {
				if got := compatible(test.current, test.candidate); got != test.accepted {
					t.Errorf("%s accepted=%v want %v", mode, got, test.accepted)
				}
			}
		})
	}
}

func TestNativeLocalUpgradeWithSignedObfuscationEvidence(t *testing.T) {
	fixture := newNativeSignedFixture(t)
	filename, target := nativeLocalPackage(t, fixture, fixture.old, nativeLocalTestKey,
		func(manifest *NativeManifest, files map[string][]byte) {
			manifest.Version = "1.4.1"
			files["bin/control-api"] = nativeELF("1.4.1control")
			files["evidence/obfuscation.json"] = []byte(`{"schema":"cdnca.ce.obfuscation/v1"}`)
		})
	receipt, err := fixture.runner.RunLocal(t.Context(), filename)
	if err != nil || receipt.Result != ResultApplied || receipt.TargetVersion != "1.4.1" {
		t.Fatalf("signed obfuscation evidence: %+v %v", receipt, err)
	}
	fixture.assertLinks(t, target.Digest, fixture.old.Digest)
	if status, err := fixture.runner.Probe(t.Context()); err != nil || !status.Ready || status.CurrentArtifactSHA256 != target.Digest {
		t.Fatalf("probe after obfuscated release: %+v %v", status, err)
	}
}
