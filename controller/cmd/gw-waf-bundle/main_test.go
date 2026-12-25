package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// write makes a directory of files.
func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newKey(t *testing.T) (file, public string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "waf.key")
	var out bytes.Buffer
	if err := run([]string{"keygen", "-out", file}, &out); err != nil {
		t.Fatal(err)
	}
	return file, strings.TrimSpace(out.String())
}

func TestSignAndVerify(t *testing.T) {
	rules := write(t, map[string]string{"VERSION": "4.25.3\n", "crs-setup.conf": "# setup\n", "rules/REQUEST-942.conf": "# SQL\n"})
	added := filepath.Join(write(t, map[string]string{"cve-1.conf": "# CVE\n"}), "cve-1.conf")
	oldKey, oldPublic := newKey(t)
	key, public := newKey(t)
	_, other := newKey(t)
	file := filepath.Join(t.TempDir(), "waf.bundle")
	var out bytes.Buffer
	args := []string{"sign", "-key", oldKey, "-key", key, "-rules", rules, "-add", added, "-urgent", "-version", "4.25.3-1", "-out", file}
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "version 4.25.3-1, urgent, signed 20") || !strings.Contains(out.String(), "Core Rule Set 4.25.3, 4 files") {
		t.Errorf("sign printed %q", out.String())
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{oldPublic, public} {
		b, err := open(data, []string{k})
		if err != nil {
			t.Fatal(err)
		}
		if !b.Urgent || b.Created == 0 || b.Files["rules/REQUEST-948-cve-1.conf"] != "# CVE\n" {
			t.Errorf("bundle %+v", b)
		}
		if err := run([]string{"verify", "-key", k, file}, &out); err != nil {
			t.Error(err)
		}
	}
	if _, err := open(data, []string{other}); err == nil {
		t.Error("taken with a key that did not sign it")
	}
	data[len(data)-1] ^= 1
	if _, err := open(data, []string{public}); err == nil {
		t.Error("taken after a change")
	}
}

func TestRefusesWhatProxiesWould(t *testing.T) {
	key, _ := newKey(t)
	good := map[string]string{"VERSION": "4.25.3", "crs-setup.conf": ""}
	out := filepath.Join(t.TempDir(), "waf.bundle")
	sign := func(rules, version string, more ...string) error {
		return run(append([]string{"sign", "-key", key, "-rules", rules, "-version", version, "-out", out}, more...), &bytes.Buffer{})
	}
	if err := sign(write(t, good), "1"); err != nil {
		t.Error(err)
	}
	if err := sign(write(t, good), ""); err == nil {
		t.Error("signed without a version")
	}
	if err := sign(write(t, map[string]string{"VERSION": "4.25.3"}), "1"); err == nil {
		t.Error("signed without crs-setup.conf")
	}
	if err := sign(write(t, map[string]string{"VERSION": "4.25.3", "crs-setup.conf": "", "a/b/c": ""}), "1"); err == nil {
		t.Error("signed with a file in another directory")
	}
	if err := sign(write(t, good), "1", "-add", filepath.Join(t.TempDir(), "rules.txt")); err == nil {
		t.Error("added a file the proxy would not load")
	}
}

func TestKeygenKeepsAnOldKey(t *testing.T) {
	key, _ := newKey(t)
	if err := run([]string{"keygen", "-out", key}, &bytes.Buffer{}); err == nil {
		t.Error("wrote over a key")
	}
}
