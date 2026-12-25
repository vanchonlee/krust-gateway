// Command gw-waf-bundle makes the signed rule bundles that proxies fetch
// while they run (docs/design/waf-bundles.md):
//
//	gw-waf-bundle keygen -out waf.key
//	gw-waf-bundle sign -key waf.key -rules build/crs -version 4.25.3-1 -out waf.bundle
//	gw-waf-bundle sign -key waf.key -rules build/crs -add cve-2026-1234.conf -urgent -version 4.25.3-2 -out waf.bundle
//	gw-waf-bundle verify -key <public key> waf.bundle
//
// A bundle is the line "krust-waf-bundle v1", a line "sig <Base64>" for each
// signature, an empty line, and a payload: JSON compressed with gzip. The
// Ed25519 signatures are over the first line and the payload.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	magic = "krust-waf-bundle v1\n"
	// What the proxy takes (proxy/crates/gw-proxy/src/waf_bundle.rs).
	maxBundle     = 8 << 20
	maxRules      = 32 << 20
	maxSignatures = 4
)

// plain is what the proxy takes as a version and as a file name.
var plain = regexp.MustCompile(`^[A-Za-z0-9_+-][A-Za-z0-9._+-]{0,127}$`)

// bundle is the payload.
type bundle struct {
	Version string            `json:"version"`
	Created int64             `json:"created"`
	Urgent  bool              `json:"urgent,omitempty"`
	Files   map[string]string `json:"files"`
}

// values is a flag that can be given more than once.
type values []string

func (v *values) String() string     { return strings.Join(*v, ",") }
func (v *values) Set(s string) error { *v = append(*v, s); return nil }

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "gw-waf-bundle:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gw-waf-bundle keygen|sign|verify [flags]; -h after one of them lists its flags")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "keygen":
		path := f.String("out", "", "file for the new private key (PEM); must not exist")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		return keygen(*path, out)
	case "sign":
		var keys, add values
		f.Var(&keys, "key", "private key file (PEM); again for a second signature while keys change")
		f.Var(&add, "add", "file of rules of your own (.conf), run before the Core Rule Set compares the anomaly score; can be given again")
		rules := f.String("rules", "build/crs", "directory of the Core Rule Set, as build/fetch-crs.sh leaves it")
		version := f.String("version", "", "name of this bundle, for logs and metrics")
		urgent := f.Bool("urgent", false, "proxies put it in force at once, without a trial")
		path := f.String("out", "", "bundle file to write")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if len(keys) == 0 || *path == "" {
			return errors.New("sign needs -key and -out")
		}
		files, err := readRules(*rules, add)
		if err != nil {
			return err
		}
		// The proxies order bundles by this, and count the trial from it.
		b := bundle{Version: *version, Created: time.Now().Unix(), Urgent: *urgent, Files: files}
		var private []ed25519.PrivateKey
		for _, k := range keys {
			key, err := readKey(k)
			if err != nil {
				return err
			}
			private = append(private, key)
		}
		data, err := seal(b, private)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*path, data, 0o644); err != nil {
			return err
		}
		describe(out, b, len(data))
		return nil
	case "verify":
		var keys values
		f.Var(&keys, "key", "public key (Base64), as in GatewayParameters; can be given again")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 1 {
			return errors.New("verify takes one bundle file")
		}
		data, err := os.ReadFile(f.Arg(0))
		if err != nil {
			return err
		}
		b, err := open(data, keys)
		if err != nil {
			return err
		}
		describe(out, b, len(data))
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func describe(out io.Writer, b bundle, size int) {
	urgent := ""
	if b.Urgent {
		urgent = ", urgent"
	}
	fmt.Fprintf(out, "version %s%s, signed %s, Core Rule Set %s, %d files, %d bytes\n", b.Version, urgent,
		time.Unix(b.Created, 0).UTC().Format(time.RFC3339), strings.TrimSpace(b.Files["VERSION"]), len(b.Files), size)
}

// keygen writes a new private key, and prints its public key.
func keygen(path string, out io.Writer) error {
	if path == "" {
		return errors.New("keygen needs -out")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	// Never over another key: bundles could then no longer be signed.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}), f.Close()); err != nil {
		return err
	}
	fmt.Fprintln(out, base64.StdEncoding.EncodeToString(public))
	return nil
}

func readKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return private, nil
}

// readRules reads a directory of rules, and adds files of one's own. They
// sort after the Core Rule Set's detection rules and before 949, which
// compares the anomaly score, so they can add to it or deny by themselves.
func readRules(dir string, add []string) (map[string]string, error) {
	files := map[string]string{}
	read := func(path, name string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !utf8.Valid(data) {
			return fmt.Errorf("%s: not UTF-8", path)
		}
		if !plain.MatchString(strings.TrimPrefix(name, "rules/")) {
			return fmt.Errorf("%s: only letters, digits, . _ + and - in file names", name)
		}
		if _, ok := files[name]; ok {
			return fmt.Errorf("%s: there twice", name)
		}
		files[name] = string(data)
		return nil
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		return read(path, filepath.ToSlash(name))
	})
	if err != nil {
		return nil, err
	}
	for _, need := range []string{"VERSION", "crs-setup.conf"} {
		if _, ok := files[need]; !ok {
			return nil, fmt.Errorf("%s: no %s: not a directory of build/fetch-crs.sh", dir, need)
		}
	}
	for _, path := range add {
		if filepath.Ext(path) != ".conf" {
			return nil, fmt.Errorf("%s: not a .conf file", path)
		}
		if err := read(path, "rules/REQUEST-948-"+filepath.Base(path)); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// seal writes a bundle signed with each of the keys.
func seal(b bundle, keys []ed25519.PrivateKey) ([]byte, error) {
	if !plain.MatchString(b.Version) {
		return nil, fmt.Errorf("version %q: 1 to 128 letters, digits, . _ + and -", b.Version)
	}
	if len(keys) > maxSignatures {
		return nil, fmt.Errorf("at most %d keys", maxSignatures)
	}
	data, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if len(data) > maxRules {
		return nil, fmt.Errorf("%d bytes of rules: proxies take %d", len(data), maxRules)
	}
	var payload bytes.Buffer
	gz, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gz.Write(data); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	signed := append([]byte(magic), payload.Bytes()...)
	out := bytes.NewBufferString(magic)
	for _, k := range keys {
		fmt.Fprintf(out, "sig %s\n", base64.StdEncoding.EncodeToString(ed25519.Sign(k, signed)))
	}
	out.WriteString("\n")
	out.Write(payload.Bytes())
	if out.Len() > maxBundle {
		return nil, fmt.Errorf("%d bytes: proxies take %d", out.Len(), maxBundle)
	}
	return out.Bytes(), nil
}

// open reads a bundle one of the keys signed.
func open(data []byte, keys []string) (bundle, error) {
	var b bundle
	rest, ok := bytes.CutPrefix(data, []byte(magic))
	if !ok {
		return b, errors.New("not a rule bundle of version 1")
	}
	header, payload, ok := bytes.Cut(rest, []byte("\n\n"))
	if !ok {
		return b, errors.New("no signature")
	}
	signed := append([]byte(magic), payload...)
	verified := false
	for _, k := range keys {
		public, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(public) != ed25519.PublicKeySize {
			return b, fmt.Errorf("%q is not an Ed25519 public key", k)
		}
		for line := range strings.Lines(string(header)) {
			sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(line), "sig "))
			verified = verified || err == nil && ed25519.Verify(public, signed, sig)
		}
	}
	if !verified {
		return b, errors.New("no signature by one of the keys")
	}
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return b, err
	}
	text, err := io.ReadAll(io.LimitReader(gz, maxRules+1))
	if err != nil {
		return b, err
	}
	if len(text) > maxRules {
		return b, fmt.Errorf("more than %d bytes of rules", maxRules)
	}
	if err := json.Unmarshal(text, &b); err != nil {
		return b, err
	}
	for _, name := range slices.Sorted(maps.Keys(b.Files)) {
		if !plain.MatchString(strings.TrimPrefix(name, "rules/")) {
			return b, fmt.Errorf("file name %q", name)
		}
	}
	return b, nil
}
