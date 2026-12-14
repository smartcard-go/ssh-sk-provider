//go:build cgo && unix

package sshsk_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
)

const skCHarness = `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include "sk-api.h"

#define CHECK_EQ(a, b) do { \
    if ((a) != (b)) { \
        fprintf(stderr, "FAIL %s:%d: %s (%ld) != %s (%ld)\n", __FILE__, __LINE__, #a, (long)(a), #b, (long)(b)); \
        return 1; \
    } \
} while (0)

typedef uint32_t (*fn_api_version)(void);
typedef int (*fn_enroll)(uint32_t, const uint8_t *, size_t, const char *, uint8_t, const char *, struct sk_option **, struct sk_enroll_response **);
typedef int (*fn_sign)(uint32_t, const uint8_t *, size_t, const char *, const uint8_t *, size_t, uint8_t, const char *, struct sk_option **, struct sk_sign_response **);
typedef int (*fn_load_rks)(const char *, struct sk_option **, struct sk_resident_key ***, size_t *);

static void free_enroll(struct sk_enroll_response *r) {
    if (!r) return;
    free(r->public_key);
    free(r->key_handle);
    free(r->signature);
    free(r->attestation_cert);
    free(r->authdata);
    free(r);
}

static void free_sign(struct sk_sign_response *r) {
    if (!r) return;
    free(r->sig_r);
    free(r->sig_s);
    free(r);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <lib.so>\n", argv[0]);
        return 2;
    }
    void *dl = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }

    fn_api_version api_version = (fn_api_version)dlsym(dl, "sk_api_version");
    fn_enroll enroll = (fn_enroll)dlsym(dl, "sk_enroll");
    fn_sign sign = (fn_sign)dlsym(dl, "sk_sign");
    fn_load_rks load_rks = (fn_load_rks)dlsym(dl, "sk_load_resident_keys");
    if (!api_version || !enroll || !sign || !load_rks) {
        fprintf(stderr, "missing exported sk_* symbol\n");
        return 1;
    }

    CHECK_EQ(api_version(), SSH_SK_VERSION_MAJOR);

    const uint8_t chall[] = "c-dlopen-challenge";
    const uint8_t data[] = "c-dlopen-message";

    /* Without PIN must request PIN */
    struct sk_enroll_response *er = NULL;
    CHECK_EQ(enroll(SSH_SK_ED25519, chall, sizeof(chall) - 1, "ssh:ctest",
        SSH_SK_USER_PRESENCE_REQD | SSH_SK_RESIDENT_KEY, NULL, NULL, &er), SSH_SK_ERR_PIN_REQUIRED);

    /* Enroll resident Ed25519 key with user=alice */
    struct sk_option userOpt = { "user", "alice", 0 };
    struct sk_option *opts[2] = { &userOpt, NULL };
    CHECK_EQ(enroll(SSH_SK_ED25519, chall, sizeof(chall) - 1, "ssh:ctest",
        SSH_SK_USER_PRESENCE_REQD | SSH_SK_RESIDENT_KEY | SSH_SK_USER_VERIFICATION_REQD,
        "123456", opts, &er), 0);
    CHECK_EQ(er->public_key_len, 32);
    if (er->key_handle_len == 0 || er->authdata_len == 0) {
        fprintf(stderr, "empty key_handle or authdata\n");
        return 1;
    }

    /* Sign with Ed25519 key */
    struct sk_sign_response *sr = NULL;
    CHECK_EQ(sign(SSH_SK_ED25519, data, sizeof(data) - 1, "ssh:ctest",
        er->key_handle, er->key_handle_len,
        SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD,
        "123456", NULL, &sr), 0);
    CHECK_EQ(sr->sig_r_len, 64);
    CHECK_EQ(sr->sig_s_len, 0);
    free_sign(sr);
    free_enroll(er);

    /* Enroll + sign ECDSA P-256 key */
    er = NULL;
    CHECK_EQ(enroll(SSH_SK_ECDSA, chall, sizeof(chall) - 1, "ssh:p256",
        SSH_SK_USER_PRESENCE_REQD | SSH_SK_RESIDENT_KEY,
        "123456", NULL, &er), 0);
    CHECK_EQ(er->public_key_len, 65);
    sr = NULL;
    CHECK_EQ(sign(SSH_SK_ECDSA, data, sizeof(data) - 1, "ssh:p256",
        er->key_handle, er->key_handle_len,
        SSH_SK_USER_PRESENCE_REQD, "123456", NULL, &sr), 0);
    if (sr->sig_r_len == 0 || sr->sig_s_len == 0) {
        fprintf(stderr, "empty ECDSA sig_r/sig_s\n");
        return 1;
    }
    free_sign(sr);
    free_enroll(er);

    /* Load resident keys */
    struct sk_resident_key **rks = NULL;
    size_t nrks = 0;
    CHECK_EQ(load_rks("123456", NULL, &rks, &nrks), 0);
    CHECK_EQ(nrks, 2);
    for (size_t i = 0; i < nrks; i++) {
        free(rks[i]->application);
        free(rks[i]->key.public_key);
        free(rks[i]->key.key_handle);
        free(rks[i]->key.signature);
        free(rks[i]->key.attestation_cert);
        free(rks[i]->key.authdata);
        free(rks[i]->user_id);
        free(rks[i]);
    }
    free(rks);

    printf("ssh-sk-provider C dlopen E2E OK\n");
    return 0;
}
`

func buildTestProviderSO(t *testing.T, dir string) string {
	t.Helper()
	ext := ".so"
	if runtime.GOOS == "darwin" {
		ext = ".dylib"
	}
	soPath := filepath.Join(dir, "libssh_sk_test"+ext)
	cmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", soPath, "./internal/testmodule")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testmodule: %v\n%s", err, out)
	}
	return soPath
}

func startVirtualCTAPSocket(t *testing.T, auth *ctaptest.Authenticator) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "ctap.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var lenBuf [4]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(lenBuf[:])
				if n == 0 || n > 1<<20 {
					return
				}
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				resp := auth.HandleRawCBOR(req)
				out := make([]byte, 4+len(resp))
				binary.BigEndian.PutUint32(out[0:4], uint32(len(resp)))
				copy(out[4:], resp)
				_, _ = c.Write(out)
			}(conn)
		}
	}()
	return sockPath
}

func TestCSharedSKProviderDlopenE2E(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		cc, err = exec.LookPath("cc")
		if err != nil {
			t.Skip("C compiler not available")
		}
	}

	tmp := t.TempDir()
	soPath := buildTestProviderSO(t, tmp)

	cSrc := filepath.Join(tmp, "harness.c")
	if err := os.WriteFile(cSrc, []byte(skCHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(tmp, "harness")
	args := []string{"-Wall", "-Wextra", "-Werror", "-I", "./cabi/include", cSrc, "-o", binPath}
	if runtime.GOOS == "linux" {
		args = append(args, "-ldl")
	}
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("compile C harness: %v\n%s", err, out)
	}

	out, err := exec.Command(binPath, soPath).CombinedOutput()
	if err != nil {
		t.Fatalf("C harness failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "E2E OK") {
		t.Fatalf("unexpected harness output: %s", out)
	}
	t.Logf("%s", out)
}

func TestOpenSSHKeygenRealE2E(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}

	tmp := t.TempDir()
	soPath := buildTestProviderSO(t, tmp)

	// Start a live virtual CTAP2 authenticator with PIN "123456" shared across all ssh-keygen processes.
	auth := ctaptest.New()
	if err := ctap.New(&virtualTransport{auth: auth}).SetPIN(context.Background(), []byte("123456")); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}
	sockPath := startVirtualCTAPSocket(t, auth)

	// Headless SSH_ASKPASS helper returning the FIDO2 PIN "123456".
	askpass := filepath.Join(tmp, "askpass.sh")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\necho 123456\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(),
		"SSH_SK_PROVIDER="+soPath,
		"SSH_SK_TEST_SOCK="+sockPath,
		"SSH_ASKPASS="+askpass,
		"SSH_ASKPASS_REQUIRE=force",
		"DISPLAY=:0",
	)

	runKeygen := func(dir string, stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command(keygen, args...)
		cmd.Dir = dir
		cmd.Env = env
		if stdin != nil {
			cmd.Stdin = strings.NewReader(string(stdin))
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}

	payloadPath := filepath.Join(tmp, "payload.txt")
	payload := []byte("hello real OpenSSH ssh-keygen + smartcard-go/ssh-sk-provider!\n")
	if err := os.WriteFile(payloadPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Enroll resident Ed25519-SK key with user=alice, sign payload, verify with OpenSSH itself.
	edKeyPath := filepath.Join(tmp, "id_ed25519_sk")
	runKeygen(tmp, nil, "-t", "ed25519-sk", "-O", "resident", "-O", "user=alice", "-N", "", "-f", edKeyPath, "-w", soPath)

	edPubBytes, err := os.ReadFile(edKeyPath + ".pub")
	if err != nil {
		t.Fatalf("read ed25519-sk .pub: %v", err)
	}
	if !strings.HasPrefix(string(edPubBytes), "sk-ssh-ed25519@openssh.com ") {
		t.Fatalf("unexpected Ed25519 pubkey: %s", edPubBytes)
	}

	runKeygen(tmp, nil, "-Y", "sign", "-f", edKeyPath, "-n", "file", payloadPath)
	allowedEd := filepath.Join(tmp, "allowed_ed")
	if err := os.WriteFile(allowedEd, []byte("alice@example.com "+string(edPubBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	verifyOut := runKeygen(tmp, payload, "-Y", "verify", "-f", allowedEd, "-I", "alice@example.com", "-n", "file", "-s", payloadPath+".sig")
	if !strings.Contains(verifyOut, "Good \"file\" signature") {
		t.Fatalf("unexpected Ed25519 verify output: %s", verifyOut)
	}

	// 2. Enroll ECDSA-SK (P-256) key, sign payload, verify with OpenSSH itself.
	ecKeyPath := filepath.Join(tmp, "id_ecdsa_sk")
	runKeygen(tmp, nil, "-t", "ecdsa-sk", "-O", "resident", "-O", "user=bob", "-N", "", "-f", ecKeyPath, "-w", soPath)

	ecPubBytes, err := os.ReadFile(ecKeyPath + ".pub")
	if err != nil {
		t.Fatalf("read ecdsa-sk .pub: %v", err)
	}
	if !strings.HasPrefix(string(ecPubBytes), "sk-ecdsa-sha2-nistp256@openssh.com ") {
		t.Fatalf("unexpected ECDSA pubkey: %s", ecPubBytes)
	}

	payloadEC := filepath.Join(tmp, "payload_ec.txt")
	if err := os.WriteFile(payloadEC, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	runKeygen(tmp, nil, "-Y", "sign", "-f", ecKeyPath, "-n", "file", payloadEC)
	allowedEC := filepath.Join(tmp, "allowed_ec")
	if err := os.WriteFile(allowedEC, []byte("bob@example.com "+string(ecPubBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	verifyEC := runKeygen(tmp, payload, "-Y", "verify", "-f", allowedEC, "-I", "bob@example.com", "-n", "file", "-s", payloadEC+".sig")
	if !strings.Contains(verifyEC, "Good \"file\" signature") {
		t.Fatalf("unexpected ECDSA verify output: %s", verifyEC)
	}

	// 3. Download resident keys via `ssh-keygen -K -w` into a fresh directory.
	rkDir := filepath.Join(tmp, "rk")
	if err := os.MkdirAll(rkDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runKeygen(rkDir, nil, "-K", "-N", "", "-w", soPath)

	entries, err := os.ReadDir(rkDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"id_ed25519_sk_rk_alice", "id_ed25519_sk_rk_alice.pub", "id_ecdsa_sk_rk_bob", "id_ecdsa_sk_rk_bob.pub"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh-keygen -K missing %q in %v", want, names)
		}
	}
}
