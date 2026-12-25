package transfer

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestIn(t *testing.T) {
	x := strings.Repeat("aB3d", 12)
	wide := func(s string) string { return "\xff\xfe" + strings.Join(strings.Split(s, ""), "\x00") + "\x00" }
	// Written in two parts, so that no scanner takes this file for a leak.
	for i, secret := range []string{
		"ghp" + "_" + x[:36], "ghs" + "_" + x[:36], "ghs" + "_1234567_" + "eyJhbGci." + x[:15] + "-" + x[:15] + "_." + x, "github" + "_pat_" + x, "cfut" + "_" + x, "cfat" + "_" + x, "cfk" + "_" + x, "cfast" + "_" + x,
		"sk-" + "ant-oat01-" + x, "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "-----BEGIN " + "PRIVATE KEY-----",
		"-----BEGIN " + "PGP PRIVATE KEY BLOCK-----", "AGE-SECRET" + "-KEY-1" + strings.ToUpper(x), "PuTTY-User" + "-Key-File-3: ssh-ed25519",
	} {
		places := []int{0}
		if i == 0 { // where the file is cut does not depend on the secret
			places = []int{0, 1, 64<<10 - 60, 64<<10 - 10, 64 << 10, 128<<10 - 150, 200_000}
		}
		for _, before := range places {
			text := strings.Repeat(".", before) + secret + strings.Repeat(".", 300)
			for _, text := range []string{text, wide(text)} {
				err := In(iotest.HalfReader(strings.NewReader(text)))
				if err == nil || strings.Contains(err.Error(), secret) {
					t.Errorf("%s... after %d bytes: %v", secret[:8], before, err)
				}
			}
		}
	}
	for _, text := range []string{
		"", "hello", "ghp_ is how a token starts", "the ghs_installation_token_of_the_app field", "-----BEGIN CERTIFICATE-----", "-----BEGIN PUBLIC KEY-----", "a cfut_ token",
		strings.Repeat("\x00", 200_000), strings.Repeat("0123456789abcdef", 20_000),
	} {
		if err := In(strings.NewReader(text)); err != nil {
			t.Errorf("%.40q: %v", text, err)
		}
	}
	broken := errors.New("broken")
	if err := In(io.MultiReader(bytes.NewReader(make([]byte, 100)), iotest.ErrReader(broken))); !errors.Is(err, broken) {
		t.Errorf("a file that cannot be read whole is accepted: %v", err)
	}
}
