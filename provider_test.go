package sshsk_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	sshsk "github.com/smartcard-go/ssh-sk-provider"
)

type virtualTransport struct {
	auth         *ctaptest.Authenticator
	delayOnTouch time.Duration
	canceled     *atomic.Int32
}

func (t *virtualTransport) SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	if t.delayOnTouch > 0 && (cmd == ctap.CmdMakeCredential || cmd == ctap.CmdGetAssertion) {
		select {
		case <-time.After(t.delayOnTouch):
		case <-ctx.Done():
			if t.canceled != nil {
				t.canceled.Add(1)
			}
			return nil, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		if t.canceled != nil {
			t.canceled.Add(1)
		}
		return nil, ctx.Err()
	}
	req := make([]byte, 1+len(payload))
	req[0] = cmd
	copy(req[1:], payload)
	return t.auth.HandleRawCBOR(req), nil
}

func (t *virtualTransport) SendAPDU(_ context.Context, _ []byte) ([]byte, uint16, error) {
	return nil, 0, ctap.ErrUnsupported
}

func (t *virtualTransport) Wink(_ context.Context) error { return nil }
func (t *virtualTransport) Close() error                 { return nil }

type virtualDevice struct {
	id           string
	name         string
	transport    ctap.TransportKind
	auth         *ctaptest.Authenticator
	delayOnTouch time.Duration
	canceled     *atomic.Int32
}

func (d *virtualDevice) ID() string                  { return d.id }
func (d *virtualDevice) Name() string                { return d.name }
func (d *virtualDevice) Transport() ctap.TransportKind { return d.transport }
func (d *virtualDevice) Open(_ context.Context) (*ctap.Client, error) {
	return ctap.New(&virtualTransport{
		auth:         d.auth,
		delayOnTouch: d.delayOnTouch,
		canceled:     d.canceled,
	}), nil
}

func newAuthWithPIN(t *testing.T, pin string) *ctaptest.Authenticator {
	t.Helper()
	auth := ctaptest.New()
	if pin != "" {
		c := ctap.New(&virtualTransport{auth: auth})
		if err := c.SetPIN(t.Context(), []byte(pin)); err != nil {
			t.Fatalf("SetPIN: %v", err)
		}
	}
	return auth
}

// verifyOpenSSHAssertion checks the WebAuthn/OpenSSH signature payload:
// SHA-256(application) || flags || be32(counter) || SHA-256(data)
func verifyOpenSSHAssertion(t *testing.T, alg uint32, pubBytes []byte, app string, data []byte, resp *sshsk.SignResponse) {
	t.Helper()
	rpHash := sha256.Sum256([]byte(app))
	dataHash := sha256.Sum256(data)

	signed := make([]byte, 0, 32+1+4+32)
	signed = append(signed, rpHash[:]...)
	signed = append(signed, resp.Flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], resp.Counter)
	signed = append(signed, cnt[:]...)
	signed = append(signed, dataHash[:]...)

	switch alg {
	case sshsk.AlgEd25519:
		if len(pubBytes) != ed25519.PublicKeySize || len(resp.SigR) != ed25519.SignatureSize || len(resp.SigS) != 0 {
			t.Fatalf("bad Ed25519 lengths: pub=%d sigR=%d sigS=%d", len(pubBytes), len(resp.SigR), len(resp.SigS))
		}
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), signed, resp.SigR) {
			t.Fatal("Ed25519 OpenSSH assertion signature failed verification")
		}
	case sshsk.AlgECDSA:
		if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
			t.Fatalf("bad P-256 public key len=%d prefix=0x%x", len(pubBytes), pubBytes[0])
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(pubBytes[1:33]),
			Y:     new(big.Int).SetBytes(pubBytes[33:65]),
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(resp.SigR), new(big.Int).SetBytes(resp.SigS)) {
			t.Fatal("ECDSA P-256 OpenSSH assertion signature failed verification")
		}
	case sshsk.AlgECDSAP384:
		if len(pubBytes) != 97 || pubBytes[0] != 0x04 {
			t.Fatalf("bad P-384 public key len=%d", len(pubBytes))
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P384(),
			X:     new(big.Int).SetBytes(pubBytes[1:49]),
			Y:     new(big.Int).SetBytes(pubBytes[49:97]),
		}
		digest := sha512.Sum384(signed)
		if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(resp.SigR), new(big.Int).SetBytes(resp.SigS)) {
			t.Fatal("ECDSA P-384 OpenSSH assertion signature failed verification")
		}
	default:
		t.Fatalf("unexpected alg %d", alg)
	}
}

func TestEnrollSignAndResidentKeysAllAlgorithms(t *testing.T) {
	ctx := t.Context()
	auth := newAuthWithPIN(t, "123456")
	dev := &virtualDevice{id: "hid://key-1", name: "Virtual YubiKey", transport: ctap.TransportHID, auth: auth}
	prov := sshsk.NewProvider(sshsk.WithDevices(dev))

	challenge := []byte("openssh-enroll-challenge-0123456789")
	msg := []byte("openssh-session-payload-to-sign")

	// 1. Ed25519 resident key with user=alice and verify-required.
	// Without PIN must return ErrPINRequired.
	_, err := prov.Enroll(ctx, sshsk.AlgEd25519, challenge, "ssh:prod",
		sshsk.FlagUserPresenceRequired|sshsk.FlagResidentKey|sshsk.FlagUserVerificationRequired,
		nil, []sshsk.SKOption{{Name: "user", Value: "alice"}},
	)
	if !errors.Is(err, sshsk.ErrPINRequired) {
		t.Fatalf("Enroll without PIN = %v, want ErrPINRequired", err)
	}

	edEnroll, err := prov.Enroll(ctx, sshsk.AlgEd25519, challenge, "ssh:prod",
		sshsk.FlagUserPresenceRequired|sshsk.FlagResidentKey|sshsk.FlagUserVerificationRequired,
		[]byte("123456"), []sshsk.SKOption{{Name: "user", Value: "alice"}},
	)
	if err != nil {
		t.Fatalf("Enroll(Ed25519 resident): %v", err)
	}
	if len(edEnroll.PublicKey) != 32 || len(edEnroll.KeyHandle) == 0 || len(edEnroll.AuthData) == 0 {
		t.Fatalf("unexpected Ed25519 enroll response: pub=%d kh=%d auth=%d", len(edEnroll.PublicKey), len(edEnroll.KeyHandle), len(edEnroll.AuthData))
	}

	// Duplicate resident enroll without FlagForceOperation must fail with ErrCredentialExists.
	_, err = prov.Enroll(ctx, sshsk.AlgEd25519, challenge, "ssh:prod",
		sshsk.FlagUserPresenceRequired|sshsk.FlagResidentKey,
		[]byte("123456"), []sshsk.SKOption{{Name: "user", Value: "alice"}},
	)
	if !errors.Is(err, sshsk.ErrCredentialExists) {
		t.Fatalf("duplicate resident Enroll = %v, want ErrCredentialExists", err)
	}

	// Sign with Ed25519 key (without PIN must return ErrPINRequired when UV required).
	_, err = prov.Sign(ctx, sshsk.AlgEd25519, msg, "ssh:prod", edEnroll.KeyHandle,
		sshsk.FlagUserPresenceRequired|sshsk.FlagUserVerificationRequired, nil, nil)
	if !errors.Is(err, sshsk.ErrPINRequired) {
		t.Fatalf("Sign(UV) without PIN = %v, want ErrPINRequired", err)
	}

	edSign, err := prov.Sign(ctx, sshsk.AlgEd25519, msg, "ssh:prod", edEnroll.KeyHandle,
		sshsk.FlagUserPresenceRequired|sshsk.FlagUserVerificationRequired, []byte("123456"), nil)
	if err != nil {
		t.Fatalf("Sign(Ed25519): %v", err)
	}
	verifyOpenSSHAssertion(t, sshsk.AlgEd25519, edEnroll.PublicKey, "ssh:prod", msg, edSign)

	// 2. ECDSA P-256 resident key with user=bob.
	ecEnroll, err := prov.Enroll(ctx, sshsk.AlgECDSA, challenge, "ssh:",
		sshsk.FlagUserPresenceRequired|sshsk.FlagResidentKey,
		[]byte("123456"), []sshsk.SKOption{{Name: "user", Value: "bob"}},
	)
	if err != nil {
		t.Fatalf("Enroll(ECDSA P-256): %v", err)
	}
	ecSign, err := prov.Sign(ctx, sshsk.AlgECDSA, msg, "ssh:", ecEnroll.KeyHandle,
		sshsk.FlagUserPresenceRequired, []byte("123456"), nil)
	if err != nil {
		t.Fatalf("Sign(ECDSA P-256): %v", err)
	}
	verifyOpenSSHAssertion(t, sshsk.AlgECDSA, ecEnroll.PublicKey, "ssh:", msg, ecSign)

	// 3. ECDSA P-384 enroll + sign.
	p384Enroll, err := prov.Enroll(ctx, sshsk.AlgECDSAP384, challenge, "ssh:p384",
		sshsk.FlagUserPresenceRequired|sshsk.FlagResidentKey,
		[]byte("123456"), []sshsk.SKOption{{Name: "user", Value: "carol"}},
	)
	if err != nil {
		t.Fatalf("Enroll(ECDSA P-384): %v", err)
	}
	if len(p384Enroll.PublicKey) != 97 {
		t.Fatalf("P-384 public key len = %d, want 97", len(p384Enroll.PublicKey))
	}
	p384Sign, err := prov.Sign(ctx, sshsk.AlgECDSAP384, msg, "ssh:p384", p384Enroll.KeyHandle,
		sshsk.FlagUserPresenceRequired, []byte("123456"), nil)
	if err != nil {
		t.Fatalf("Sign(ECDSA P-384): %v", err)
	}
	verifyOpenSSHAssertion(t, sshsk.AlgECDSAP384, p384Enroll.PublicKey, "ssh:p384", msg, p384Sign)

	// 4. LoadResidentKeys must return only ssh:* keys (excluding pre-seeded github.com/alice)
	// and preserve user_id + verify-required flag.
	if _, err := prov.LoadResidentKeys(ctx, nil, nil); !errors.Is(err, sshsk.ErrPINRequired) {
		t.Fatalf("LoadResidentKeys without PIN = %v, want ErrPINRequired", err)
	}
	rks, err := prov.LoadResidentKeys(ctx, []byte("123456"), nil)
	if err != nil {
		t.Fatalf("LoadResidentKeys: %v", err)
	}
	if len(rks) != 3 {
		t.Fatalf("LoadResidentKeys returned %d keys, want 3 (ed25519, p256, p384)", len(rks))
	}
	var foundAlice bool
	for _, rk := range rks {
		if rk.Application == "ssh:prod" && rk.Alg == sshsk.AlgEd25519 {
			foundAlice = true
			if rk.Flags&sshsk.FlagUserVerificationRequired == 0 {
				t.Fatalf("alice resident key missing FlagUserVerificationRequired: 0x%x", rk.Flags)
			}
			if !bytes.HasPrefix(rk.UserID, []byte("alice\x00")) || len(rk.UserID) != 32 {
				t.Fatalf("alice UserID = %x, want 32-byte NUL-padded 'alice'", rk.UserID)
			}
			if !bytes.Equal(rk.Key.PublicKey, edEnroll.PublicKey) {
				t.Fatal("alice resident public key mismatch")
			}
		}
	}
	if !foundAlice {
		t.Fatal("LoadResidentKeys missing ssh:prod alice Ed25519 key")
	}

	// 5. Unknown required SKOption must fail with ErrUnsupported.
	if _, err := prov.Enroll(ctx, sshsk.AlgEd25519, challenge, "ssh:", 0, []byte("123456"),
		[]sshsk.SKOption{{Name: "unknown-opt", Value: "1", Required: true}},
	); !errors.Is(err, sshsk.ErrUnsupported) {
		t.Fatalf("unknown required option = %v, want ErrUnsupported", err)
	}
}

func TestParallelMultiKeyTouchRaceAndCancel(t *testing.T) {
	ctx := t.Context()

	var slowCanceled atomic.Int32
	slowAuth := ctaptest.New()
	fastAuth := ctaptest.New()

	slowDev := &virtualDevice{
		id:           "hid://slow-key",
		name:         "Slow Key",
		transport:    ctap.TransportHID,
		auth:         slowAuth,
		delayOnTouch: 2 * time.Second,
		canceled:     &slowCanceled,
	}
	fastDev := &virtualDevice{
		id:           "nfc://fast-key",
		name:         "Fast NFC Key",
		transport:    ctap.TransportNFC,
		auth:         fastAuth,
		delayOnTouch: 15 * time.Millisecond,
	}

	prov := sshsk.NewProvider(sshsk.WithDevices(slowDev, fastDev))

	start := time.Now()
	enrollResp, err := prov.Enroll(ctx, sshsk.AlgEd25519, []byte("race-challenge"), "ssh:race",
		sshsk.FlagUserPresenceRequired, nil, nil)
	if err != nil {
		t.Fatalf("parallel Enroll race failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("parallel Enroll took %v, expected fast key to win quickly", elapsed)
	}
	if slowCanceled.Load() == 0 {
		t.Fatal("expected slow key context to be canceled when fast key won")
	}

	// Now sign without specifying device: silent up=false probe filters out slowDev
	// (which doesn't have the key) and signs immediately on fastDev!
	msg := []byte("sign-on-winning-key")
	signResp, err := prov.Sign(ctx, sshsk.AlgEd25519, msg, "ssh:race", enrollResp.KeyHandle,
		sshsk.FlagUserPresenceRequired, nil, nil)
	if err != nil {
		t.Fatalf("Sign after race enroll: %v", err)
	}
	verifyOpenSSHAssertion(t, sshsk.AlgEd25519, enrollResp.PublicKey, "ssh:race", msg, signResp)

	// Explicit device= selector targeting slowDev must fail with ErrDeviceNotFound for fastDev's key.
	slowDev.delayOnTouch = 0
	if _, err := prov.Sign(ctx, sshsk.AlgEd25519, msg, "ssh:race", enrollResp.KeyHandle,
		sshsk.FlagUserPresenceRequired, nil, []sshsk.SKOption{{Name: "device", Value: "Slow Key"}},
	); !errors.Is(err, sshsk.ErrDeviceNotFound) {
		t.Fatalf("Sign on wrong explicit device = %v, want ErrDeviceNotFound", err)
	}
}
