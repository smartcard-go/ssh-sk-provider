// Package sshsk implements an OpenSSH Security Key (SSH_SK_PROVIDER) middleware
// engine in pure Go on top of [github.com/smartcard-go/ctap], supporting USB HID
// and PC/SC NFC FIDO2/CTAP2 authenticators, ES256/ES384/Ed25519 keys,
// discoverable (resident) keys, credProtect, PIN/UV verification, and parallel
// multi-key touch racing.
//
// The core package has zero cgo dependencies so it can be unit-tested cleanly
// with [github.com/smartcard-go/ctap/ctaptest]. Use [github.com/smartcard-go/ssh-sk-provider/cabi]
// and -buildmode=c-shared to produce a loadable OpenSSH provider library.
package sshsk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/ctap"
)

// OpenSSH sk-api.h ABI version and flags (OpenSSH sk-api.h v1.16).
const (
	VersionMajor     uint32 = 0x000a0000
	VersionMajorMask uint32 = 0xffff0000

	FlagUserPresenceRequired     uint8 = 0x01
	FlagUserVerificationRequired uint8 = 0x04
	FlagForceOperation           uint8 = 0x10
	FlagResidentKey              uint8 = 0x20

	AlgECDSA     uint32 = 0x00 // ECDSA P-256 (COSE ES256, -7)
	AlgEd25519   uint32 = 0x01 // Ed25519 (COSE EdDSA, -8)
	AlgECDSAP384 uint32 = 0x02 // ECDSA P-384 (COSE ES384, -35)
)

// Error represents an OpenSSH sk-api.h negative return code.
type Error int

const (
	ErrGeneral          Error = -1 // SSH_SK_ERR_GENERAL
	ErrUnsupported      Error = -2 // SSH_SK_ERR_UNSUPPORTED
	ErrPINRequired      Error = -3 // SSH_SK_ERR_PIN_REQUIRED
	ErrDeviceNotFound   Error = -4 // SSH_SK_ERR_DEVICE_NOT_FOUND
	ErrCredentialExists Error = -5 // SSH_SK_ERR_CREDENTIAL_EXISTS
)

// Error implements the error interface.
func (e Error) Error() string {
	switch e {
	case ErrGeneral:
		return "ssh-sk: general error (-1)"
	case ErrUnsupported:
		return "ssh-sk: unsupported operation or algorithm (-2)"
	case ErrPINRequired:
		return "ssh-sk: PIN or user verification required (-3)"
	case ErrDeviceNotFound:
		return "ssh-sk: security key not found (-4)"
	case ErrCredentialExists:
		return "ssh-sk: resident credential already exists (-5)"
	default:
		return fmt.Sprintf("ssh-sk: error (%d)", int(e))
	}
}

// Code extracts the OpenSSH sk-api.h integer status code from err (0 for nil,
// or ErrGeneral for non-Error errors).
func Code(err error) int {
	if err == nil {
		return 0
	}
	if e, ok := errors.AsType[Error](err); ok {
		return int(e)
	}
	return int(ErrGeneral)
}

// SKOption mirrors OpenSSH's struct sk_option.
type SKOption struct {
	Name     string
	Value    string
	Required bool
}

// EnrollResponse mirrors OpenSSH's struct sk_enroll_response.
type EnrollResponse struct {
	Flags           uint8
	PublicKey       []byte
	KeyHandle       []byte
	Signature       []byte
	AttestationCert []byte
	AuthData        []byte
}

// SignResponse mirrors OpenSSH's struct sk_sign_response.
type SignResponse struct {
	Flags   uint8
	Counter uint32
	SigR    []byte
	SigS    []byte
}

// ResidentKey mirrors OpenSSH's struct sk_resident_key.
type ResidentKey struct {
	Alg         uint32
	Slot        uint
	Application string
	Key         EnrollResponse
	Flags       uint8
	UserID      []byte
}

// Device represents a single FIDO2/CTAP2 authenticator that can be opened on demand.
type Device interface {
	ID() string
	Name() string
	Transport() ctap.TransportKind
	Open(ctx context.Context) (*ctap.Client, error)
}

type descriptorDevice struct {
	desc ctap.DeviceDescriptor
}

func (d descriptorDevice) ID() string                  { return d.desc.Path }
func (d descriptorDevice) Name() string                { return d.desc.Name }
func (d descriptorDevice) Transport() ctap.TransportKind { return d.desc.Transport }
func (d descriptorDevice) Open(ctx context.Context) (*ctap.Client, error) {
	return ctap.OpenDescriptor(ctx, d.desc)
}

// Option configures a [Provider].
type Option func(*Provider)

// WithDeviceSelector restricts operations to the authenticator matching selector
// (0-based index, exact path, or case-insensitive substring of path/name).
func WithDeviceSelector(selector string) Option {
	return func(p *Provider) { p.defaultSelector = selector }
}

// WithTransport sets the default discovery transport (auto, hid, or nfc).
func WithTransport(kind ctap.TransportKind) Option {
	return func(p *Provider) { p.transport = kind }
}

// WithDevices injects a fixed list of authenticators (used for tests or custom transports).
func WithDevices(devs ...Device) Option {
	return func(p *Provider) {
		p.discover = func(context.Context, ctap.TransportKind) ([]Device, error) {
			return slices.Clone(devs), nil
		}
	}
}

// WithDiscoverFunc overrides device discovery cleanly.
func WithDiscoverFunc(fn func(context.Context, ctap.TransportKind) ([]Device, error)) Option {
	return func(p *Provider) { p.discover = fn }
}

// WithTimeout configures the maximum wait duration for user touch / authenticator I/O.
func WithTimeout(d time.Duration) Option {
	return func(p *Provider) {
		if d > 0 {
			p.timeout = d
		}
	}
}

// WithDebug writes diagnostic traces to w.
func WithDebug(w io.Writer) Option {
	return func(p *Provider) { p.debugW = w }
}

// Provider implements OpenSSH's sk_enroll, sk_sign, and sk_load_resident_keys
// operations on top of [github.com/smartcard-go/ctap].
type Provider struct {
	defaultSelector string
	transport       ctap.TransportKind
	timeout         time.Duration
	discover        func(context.Context, ctap.TransportKind) ([]Device, error)
	debugW          io.Writer
}

// NewProvider returns a configured [Provider].
func NewProvider(opts ...Option) *Provider {
	p := &Provider{
		transport: ctap.TransportAuto,
		timeout:   60 * time.Second,
		discover:  defaultDiscover,
	}
	if os.Getenv("SSH_SK_DEBUG") != "" {
		p.debugW = os.Stderr
	}
	for _, o := range opts {
		if o != nil {
			o(p)
		}
	}
	return p
}

var (
	regMu       sync.RWMutex
	regProvider *Provider
)

// Register sets the process-wide [Provider] used by the cabi C exports.
func Register(p *Provider) {
	regMu.Lock()
	regProvider = p
	regMu.Unlock()
}

// Registered returns the registered [Provider], creating a default hardware
// provider on first use if none was registered.
func Registered() *Provider {
	regMu.RLock()
	p := regProvider
	regMu.RUnlock()
	if p != nil {
		return p
	}
	regMu.Lock()
	defer regMu.Unlock()
	if regProvider == nil {
		regProvider = NewProvider()
	}
	return regProvider
}

func (p *Provider) debugf(format string, args ...any) {
	if p.debugW != nil {
		_, _ = fmt.Fprintf(p.debugW, "ssh-sk-provider: "+format+"\n", args...)
	}
}

func defaultDiscover(ctx context.Context, transport ctap.TransportKind) ([]Device, error) {
	descs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: transport})
	if err != nil {
		return nil, err
	}
	devs := make([]Device, len(descs))
	for i, d := range descs {
		devs[i] = descriptorDevice{desc: d}
	}
	return devs, nil
}

func (p *Provider) effectiveTransport() ctap.TransportKind {
	if env := strings.TrimSpace(os.Getenv("SSH_SK_TRANSPORT")); env != "" {
		switch strings.ToLower(env) {
		case "hid":
			return ctap.TransportHID
		case "nfc":
			return ctap.TransportNFC
		case "auto":
			return ctap.TransportAuto
		}
	}
	if p.transport != "" {
		return p.transport
	}
	return ctap.TransportAuto
}

func (p *Provider) effectiveSelector(optDevice string) string {
	if s := strings.TrimSpace(optDevice); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("SSH_SK_DEVICE")); s != "" {
		return s
	}
	return strings.TrimSpace(p.defaultSelector)
}

func (p *Provider) candidates(ctx context.Context, optDevice string) ([]Device, error) {
	devs, err := p.discover(ctx, p.effectiveTransport())
	if err != nil {
		p.debugf("discover failed: %v", err)
		return nil, fmt.Errorf("%w: %v", ErrDeviceNotFound, err)
	}
	if len(devs) == 0 {
		return nil, ErrDeviceNotFound
	}
	sel := p.effectiveSelector(optDevice)
	if sel == "" {
		return devs, nil
	}
	matched := matchDevices(devs, sel)
	if len(matched) == 0 {
		p.debugf("no device matched selector %q among %d authenticators", sel, len(devs))
		return nil, ErrDeviceNotFound
	}
	return matched, nil
}

func matchDevices(devs []Device, sel string) []Device {
	// Numeric 0-based index match.
	var idx int
	if _, err := fmt.Sscanf(sel, "%d", &idx); err == nil && fmt.Sprintf("%d", idx) == sel && idx >= 0 && idx < len(devs) {
		return []Device{devs[idx]}
	}
	// Exact ID/name match.
	for _, d := range devs {
		if d.ID() == sel || strings.EqualFold(d.Name(), sel) {
			return []Device{d}
		}
	}
	// Case-insensitive substring match.
	low := strings.ToLower(sel)
	var out []Device
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.ID()), low) ||
			strings.Contains(strings.ToLower(d.Name()), low) {
			out = append(out, d)
		}
	}
	return out
}

func coseAlgForSK(alg uint32) (int, error) {
	switch alg {
	case AlgECDSA:
		return ctap.COSEAlgES256, nil
	case AlgEd25519:
		return ctap.COSEAlgEdDSA, nil
	case AlgECDSAP384:
		return ctap.COSEAlgES384, nil
	default:
		return 0, fmt.Errorf("%w: algorithm %d", ErrUnsupported, alg)
	}
}

func skAlgForCOSE(coseAlg int) (uint32, bool) {
	switch coseAlg {
	case ctap.COSEAlgES256, ctap.COSEAlgESP256:
		return AlgECDSA, true
	case ctap.COSEAlgEdDSA, ctap.COSEAlgEd25519:
		return AlgEd25519, true
	case ctap.COSEAlgES384, ctap.COSEAlgESP384:
		return AlgECDSAP384, true
	default:
		return 0, false
	}
}

func parseEnrollOptions(opts []SKOption) (device string, userID []byte, err error) {
	userID = make([]byte, 32)
	for _, o := range opts {
		switch o.Name {
		case "device":
			device = o.Value
		case "user":
			// Match OpenSSH sk-usbhid.c strlcpy(user_id, value, 32): NUL-terminated inside 32 bytes.
			if len(o.Value) >= len(userID) {
				return "", nil, fmt.Errorf("%w: user option too long (%d >= 32)", ErrGeneral, len(o.Value))
			}
			copy(userID, o.Value)
		default:
			if o.Required {
				return "", nil, fmt.Errorf("%w: unsupported required option %q", ErrUnsupported, o.Name)
			}
		}
	}
	return device, userID, nil
}

func parseDeviceOnlyOptions(opts []SKOption) (device string, err error) {
	for _, o := range opts {
		switch o.Name {
		case "device":
			device = o.Value
		default:
			if o.Required {
				return "", fmt.Errorf("%w: unsupported required option %q", ErrUnsupported, o.Name)
			}
		}
	}
	return device, nil
}

// Enroll implements OpenSSH sk_enroll.
func (p *Provider) Enroll(
	ctx context.Context,
	alg uint32,
	challenge []byte,
	application string,
	flags uint8,
	pin []byte,
	options []SKOption,
) (*EnrollResponse, error) {
	if application == "" {
		return nil, fmt.Errorf("%w: empty application", ErrGeneral)
	}
	coseAlg, err := coseAlgForSK(alg)
	if err != nil {
		return nil, err
	}
	optDevice, userID, err := parseEnrollOptions(options)
	if err != nil {
		return nil, err
	}

	opCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	devs, err := p.candidates(opCtx, optDevice)
	if err != nil {
		return nil, err
	}

	challengeHash := sha256.Sum256(challenge)
	return raceDevices(opCtx, devs, func(devCtx context.Context, dev Device) (*EnrollResponse, error) {
		return p.enrollOnDevice(devCtx, dev, alg, coseAlg, challengeHash[:], application, userID, flags, pin)
	})
}

func (p *Provider) enrollOnDevice(
	ctx context.Context,
	dev Device,
	alg uint32,
	coseAlg int,
	challengeHash []byte,
	application string,
	userID []byte,
	flags uint8,
	pin []byte,
) (*EnrollResponse, error) {
	client, err := dev.Open(ctx)
	if err != nil {
		p.debugf("open %s: %v", dev.ID(), err)
		return nil, mapCTAPError(err)
	}
	defer func() { _ = client.Close() }()

	info, err := client.GetInfo(ctx)
	if err != nil {
		return nil, mapCTAPError(err)
	}

	isResident := flags&FlagResidentKey != 0
	isUV := flags&FlagUserVerificationRequired != 0
	isForce := flags&FlagForceOperation != 0

	// Match OpenSSH security invariant: refuse resident or verify-required keys
	// on authenticators that do not support the credProtect extension.
	var exts map[string]any
	if isResident || isUV {
		if !info.SupportsExtension("credProtect") {
			p.debugf("%s does not support credProtect", dev.ID())
			return nil, ErrUnsupported
		}
		credProt := uint(2) // userVerificationOptionalWithCredentialIDList
		if isUV {
			credProt = 3 // userVerificationRequired
		}
		exts = map[string]any{"credProtect": credProt}
	}

	// Obtain PIN/UV auth token when PIN is provided or required.
	var pinTok *ctap.PINToken
	pinSet := info.Options["clientPin"]
	hasUV := info.Options["uv"]
	if len(pin) > 0 {
		tok, perr := client.GetPINToken(ctx, pin, ctap.PermMakeCredential|ctap.PermGetAssertion, application)
		if perr != nil {
			return nil, mapCTAPError(perr)
		}
		defer tok.Clear()
		pinTok = tok
	} else if (isUV || isResident || pinSet) && !hasUV {
		if pinSet || isUV {
			return nil, ErrPINRequired
		}
	}

	// Duplicate resident-key check unless SSH_SK_FORCE_OPERATION is set.
	if isResident && !isForce {
		exists, lerr := checkResidentExists(ctx, client, info, application, userID, pinTok)
		if lerr != nil {
			return nil, lerr
		}
		if exists {
			return nil, ErrCredentialExists
		}
	}

	mcOpts := map[string]bool{}
	if isResident {
		mcOpts["rk"] = true
	}
	if pinTok == nil && isUV && hasUV {
		mcOpts["uv"] = true
	}

	resp, err := client.MakeCredential(ctx, ctap.MakeCredentialRequest{
		ClientDataHash: challengeHash,
		RP:             ctap.RelyingParty{ID: application},
		User: ctap.UserEntity{
			ID:          userID,
			Name:        "openssh",
			DisplayName: "openssh",
		},
		PubKeyCredParams: []ctap.PubKeyCredParam{{Type: "public-key", Alg: coseAlg}},
		Extensions:       exts,
		Options:          mcOpts,
		PinToken:         pinTok,
	})
	if err != nil {
		p.debugf("MakeCredential(%s): %v", dev.ID(), err)
		return nil, mapCTAPError(err)
	}

	ad, err := ctap.ParseAuthData(resp.AuthData)
	if err != nil {
		return nil, fmt.Errorf("%w: parse authData: %v", ErrGeneral, err)
	}
	if ad.CredentialPublicKey == nil {
		return nil, fmt.Errorf("%w: missing credential public key", ErrGeneral)
	}
	pubBytes, err := packPublicKey(alg, ad.CredentialPublicKey)
	if err != nil {
		return nil, err
	}

	out := &EnrollResponse{
		Flags:     flags,
		PublicKey: pubBytes,
		KeyHandle: bytes.Clone(ad.CredentialID),
		AuthData:  cborEncodeBytes(resp.AuthData),
	}
	if sig, ok := resp.AttStmt["sig"].([]byte); ok && len(sig) > 0 {
		out.Signature = bytes.Clone(sig)
	}
	if x5c, ok := resp.AttStmt["x5c"].([]any); ok && len(x5c) > 0 {
		if leaf, ok := x5c[0].([]byte); ok && len(leaf) > 0 {
			out.AttestationCert = bytes.Clone(leaf)
		}
	}
	return out, nil
}

func checkResidentExists(
	ctx context.Context,
	client *ctap.Client,
	info *ctap.AuthenticatorInfo,
	application string,
	userID []byte,
	pinTok *ctap.PINToken,
) (bool, error) {
	zeroHash := make([]byte, 32)
	gaOpts := map[string]bool{"up": false}
	if pinTok == nil && info.Options["uv"] {
		gaOpts["uv"] = true
	}
	asserts, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
		RPID:           application,
		ClientDataHash: zeroHash,
		Options:        gaOpts,
		PinToken:       pinTok,
	})
	if err != nil {
		var se ctap.StatusError
		if errors.As(err, &se) && (byte(se) == ctap.StatusNoCredentials || byte(se) == ctap.StatusInvalidCredential) {
			return false, nil
		}
		return false, mapCTAPError(err)
	}
	for _, a := range asserts {
		if a.User != nil && bytes.Equal(a.User.ID, userID) {
			return true, nil
		}
	}
	return false, nil
}

// Sign implements OpenSSH sk_sign.
func (p *Provider) Sign(
	ctx context.Context,
	alg uint32,
	data []byte,
	application string,
	keyHandle []byte,
	flags uint8,
	pin []byte,
	options []SKOption,
) (*SignResponse, error) {
	if _, err := coseAlgForSK(alg); err != nil {
		return nil, err
	}
	if application == "" || len(keyHandle) == 0 {
		return nil, fmt.Errorf("%w: missing application or key handle", ErrGeneral)
	}
	optDevice, err := parseDeviceOnlyOptions(options)
	if err != nil {
		return nil, err
	}

	opCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	devs, err := p.candidates(opCtx, optDevice)
	if err != nil {
		return nil, err
	}

	// When multiple authenticators are connected and no explicit device was
	// requested, silently probe with up=false first so unrelated keys do not blink.
	if len(devs) > 1 && p.effectiveSelector(optDevice) == "" {
		filtered := p.probeSigningCandidates(opCtx, devs, application, keyHandle)
		if len(filtered) == 0 {
			return nil, ErrDeviceNotFound
		}
		devs = filtered
	}

	dataHash := sha256.Sum256(data)
	return raceDevices(opCtx, devs, func(devCtx context.Context, dev Device) (*SignResponse, error) {
		return p.signOnDevice(devCtx, dev, alg, dataHash[:], application, keyHandle, flags, pin)
	})
}

func (p *Provider) signOnDevice(
	ctx context.Context,
	dev Device,
	alg uint32,
	dataHash []byte,
	application string,
	keyHandle []byte,
	flags uint8,
	pin []byte,
) (*SignResponse, error) {
	client, err := dev.Open(ctx)
	if err != nil {
		p.debugf("open %s: %v", dev.ID(), err)
		return nil, mapCTAPError(err)
	}
	defer func() { _ = client.Close() }()

	info, err := client.GetInfo(ctx)
	if err != nil {
		return nil, mapCTAPError(err)
	}

	wantUP := flags&FlagUserPresenceRequired != 0
	wantUV := flags&FlagUserVerificationRequired != 0

	var pinTok *ctap.PINToken
	if len(pin) > 0 {
		tok, perr := client.GetPINToken(ctx, pin, ctap.PermGetAssertion, application)
		if perr != nil {
			return nil, mapCTAPError(perr)
		}
		defer tok.Clear()
		pinTok = tok
	}

	gaOpts := map[string]bool{"up": wantUP}
	if pinTok == nil && wantUV {
		if !info.Options["uv"] {
			return nil, ErrPINRequired
		}
		gaOpts["uv"] = true
	}

	asserts, err := client.GetAssertion(ctx, ctap.GetAssertionRequest{
		RPID:           application,
		ClientDataHash: dataHash,
		AllowList:      []ctap.CredentialDescriptor{{Type: "public-key", ID: keyHandle}},
		Options:        gaOpts,
		PinToken:       pinTok,
	})
	if err != nil {
		p.debugf("GetAssertion(%s): %v", dev.ID(), err)
		return nil, mapCTAPError(err)
	}
	if len(asserts) == 0 {
		return nil, ErrDeviceNotFound
	}
	a := asserts[0]
	ad, err := ctap.ParseAuthData(a.AuthData)
	if err != nil {
		return nil, fmt.Errorf("%w: parse assertion authData: %v", ErrGeneral, err)
	}

	sigR, sigS, err := packSignature(alg, a.Signature)
	if err != nil {
		return nil, err
	}
	return &SignResponse{
		Flags:   ad.Flags,
		Counter: ad.SignCount,
		SigR:    sigR,
		SigS:    sigS,
	}, nil
}

// LoadResidentKeys implements OpenSSH sk_load_resident_keys.
func (p *Provider) LoadResidentKeys(
	ctx context.Context,
	pin []byte,
	options []SKOption,
) ([]ResidentKey, error) {
	optDevice, err := parseDeviceOnlyOptions(options)
	if err != nil {
		return nil, err
	}

	opCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	devs, err := p.candidates(opCtx, optDevice)
	if err != nil {
		return nil, err
	}

	var (
		all      []ResidentKey
		firstErr error
		anyOK    bool
	)
	for _, dev := range devs {
		rks, derr := p.loadResidentKeysOnDevice(opCtx, dev, pin)
		if derr != nil {
			p.debugf("LoadResidentKeys(%s): %v", dev.ID(), derr)
			if firstErr == nil || errors.Is(derr, ErrPINRequired) {
				firstErr = derr
			}
			continue
		}
		anyOK = true
		all = append(all, rks...)
	}
	if !anyOK && firstErr != nil {
		return nil, firstErr
	}
	return all, nil
}

func (p *Provider) loadResidentKeysOnDevice(
	ctx context.Context,
	dev Device,
	pin []byte,
) ([]ResidentKey, error) {
	client, err := dev.Open(ctx)
	if err != nil {
		return nil, mapCTAPError(err)
	}
	defer func() { _ = client.Close() }()

	info, err := client.GetInfo(ctx)
	if err != nil {
		return nil, mapCTAPError(err)
	}
	if !info.Options["credMgmt"] && !info.Options["credentialMgmtPreview"] {
		return nil, nil
	}

	var tok *ctap.PINToken
	if len(pin) > 0 {
		tok, err = client.GetPINToken(ctx, pin, ctap.PermCredentialManagement, "")
		if err != nil {
			return nil, mapCTAPError(err)
		}
	} else if info.Options["uv"] {
		tok, err = client.GetUVToken(ctx, ctap.PermCredentialManagement, "")
		if err != nil {
			return nil, mapCTAPError(err)
		}
	} else {
		return nil, ErrPINRequired
	}
	defer tok.Clear()

	creds, err := client.ListCredentials(ctx, tok)
	if err != nil {
		var se ctap.StatusError
		if errors.As(err, &se) && (byte(se) == ctap.StatusNoCredentials || byte(se) == ctap.StatusInvalidCommand) {
			return nil, nil
		}
		return nil, mapCTAPError(err)
	}

	var out []ResidentKey
	for i, c := range creds {
		if !strings.HasPrefix(strings.ToLower(c.RP.ID), "ssh:") {
			continue
		}
		if c.PublicKey == nil {
			continue
		}
		skAlg, ok := skAlgForCOSE(c.PublicKey.Algorithm)
		if !ok {
			continue
		}
		pubBytes, err := packPublicKey(skAlg, c.PublicKey)
		if err != nil {
			continue
		}
		var rkFlags uint8 = FlagResidentKey
		if c.CredProtect == 3 {
			rkFlags |= FlagUserVerificationRequired
		}
		out = append(out, ResidentKey{
			Alg:         skAlg,
			Slot:        uint(i),
			Application: c.RP.ID,
			Flags:       rkFlags,
			UserID:      bytes.Clone(c.User.ID),
			Key: EnrollResponse{
				Flags:     rkFlags,
				PublicKey: pubBytes,
				KeyHandle: bytes.Clone(c.CredentialID.ID),
			},
		})
	}
	return out, nil
}

func packPublicKey(alg uint32, k *ctap.COSEKey) ([]byte, error) {
	switch alg {
	case AlgECDSA:
		return packECDSAPublicKey(k, 32)
	case AlgECDSAP384:
		return packECDSAPublicKey(k, 48)
	case AlgEd25519:
		if len(k.X) != 32 {
			return nil, fmt.Errorf("%w: unexpected Ed25519 public key length %d", ErrGeneral, len(k.X))
		}
		return bytes.Clone(k.X), nil
	default:
		return nil, ErrUnsupported
	}
}

func packECDSAPublicKey(k *ctap.COSEKey, coordLen int) ([]byte, error) {
	if len(k.X) == 0 || len(k.X) > coordLen || len(k.Y) == 0 || len(k.Y) > coordLen {
		return nil, fmt.Errorf("%w: invalid ECDSA coordinate lengths (%d, %d) for %d-byte curve", ErrGeneral, len(k.X), len(k.Y), coordLen)
	}
	out := make([]byte, 1+2*coordLen)
	out[0] = 0x04 // Uncompressed SEC1 point
	copy(out[1+coordLen-len(k.X):1+coordLen], k.X)
	copy(out[1+2*coordLen-len(k.Y):1+2*coordLen], k.Y)
	return out, nil
}

func packSignature(alg uint32, rawSig []byte) (sigR, sigS []byte, err error) {
	switch alg {
	case AlgEd25519:
		if len(rawSig) != 64 {
			return nil, nil, fmt.Errorf("%w: unexpected Ed25519 signature length %d", ErrGeneral, len(rawSig))
		}
		return bytes.Clone(rawSig), nil, nil

	case AlgECDSA, AlgECDSAP384:
		var rs struct {
			R, S *big.Int
		}
		rest, err := asn1.Unmarshal(rawSig, &rs)
		if err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil {
			return nil, nil, fmt.Errorf("%w: invalid ASN.1 ECDSA signature", ErrGeneral)
		}
		return rs.R.Bytes(), rs.S.Bytes(), nil

	default:
		return nil, nil, ErrUnsupported
	}
}

func mapCTAPError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[Error](err); ok {
		return err
	}
	if errors.Is(err, ctap.ErrNotFound) {
		return ErrDeviceNotFound
	}
	if errors.Is(err, ctap.ErrUnsupported) {
		return ErrUnsupported
	}
	var se ctap.StatusError
	if errors.As(err, &se) {
		switch byte(se) {
		case ctap.StatusUnsupportedAlgorithm, ctap.StatusUnsupportedOption:
			return ErrUnsupported
		case ctap.StatusPINRequired,
			ctap.StatusPINInvalid,
			ctap.StatusPINAuthInvalid,
			ctap.StatusPINNotSet,
			ctap.StatusOperationDenied:
			return ErrPINRequired
		case ctap.StatusNoCredentials, ctap.StatusInvalidCredential:
			return ErrDeviceNotFound
		case ctap.StatusCredentialExcluded:
			return ErrCredentialExists
		}
	}
	return fmt.Errorf("%w: %v", ErrGeneral, err)
}

// cborEncodeBytes wraps raw as a CBOR major-type-2 byte string (matching
// libfido2's fido_cred_authdata_ptr format expected by OpenSSH ssh-sk-attest-v01).
func cborEncodeBytes(raw []byte) []byte {
	n := len(raw)
	switch {
	case n < 24:
		out := make([]byte, 1+n)
		out[0] = 0x40 | byte(n)
		copy(out[1:], raw)
		return out
	case n <= 0xff:
		out := make([]byte, 2+n)
		out[0] = 0x58
		out[1] = byte(n)
		copy(out[2:], raw)
		return out
	default:
		out := make([]byte, 3+n)
		out[0] = 0x59
		binary.BigEndian.PutUint16(out[1:3], uint16(n))
		copy(out[3:], raw)
		return out
	}
}
