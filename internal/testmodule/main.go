// Command testmodule builds a self-contained OpenSSH SK provider shared library
// backed by virtual CTAP2 authenticators (either over a Unix socket configured
// by SSH_SK_TEST_SOCK or an in-memory ctaptest.Authenticator) for C dlopen and
// real ssh-keygen end-to-end tests.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	sshsk "github.com/smartcard-go/ssh-sk-provider"
	_ "github.com/smartcard-go/ssh-sk-provider/cabi"
)

type memTransport struct {
	auth *ctaptest.Authenticator
}

func (t *memTransport) SendCBOR(_ context.Context, cmd byte, payload []byte) ([]byte, error) {
	req := make([]byte, 1+len(payload))
	req[0] = cmd
	copy(req[1:], payload)
	return t.auth.HandleRawCBOR(req), nil
}

func (t *memTransport) SendAPDU(_ context.Context, _ []byte) ([]byte, uint16, error) {
	return nil, 0, ctap.ErrUnsupported
}

func (t *memTransport) Wink(_ context.Context) error { return nil }
func (t *memTransport) Close() error                 { return nil }

type memDevice struct {
	id   string
	auth *ctaptest.Authenticator
}

func (d *memDevice) ID() string                                  { return d.id }
func (d *memDevice) Name() string                                { return d.id }
func (d *memDevice) Transport() ctap.TransportKind               { return ctap.TransportHID }
func (d *memDevice) Open(_ context.Context) (*ctap.Client, error) { return ctap.New(&memTransport{auth: d.auth}), nil }

type sockTransport struct {
	path string
}

func (t *sockTransport) SendCBOR(ctx context.Context, cmd byte, payload []byte) ([]byte, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", t.path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req := make([]byte, 4+1+len(payload))
	binary.BigEndian.PutUint32(req[0:4], uint32(1+len(payload)))
	req[4] = cmd
	copy(req[5:], payload)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := binary.BigEndian.Uint32(lenBuf[:])
	if respLen > 1<<20 {
		return nil, fmt.Errorf("response too large: %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (t *sockTransport) SendAPDU(_ context.Context, _ []byte) ([]byte, uint16, error) {
	return nil, 0, ctap.ErrUnsupported
}

func (t *sockTransport) Wink(_ context.Context) error { return nil }
func (t *sockTransport) Close() error                 { return nil }

type sockDevice struct {
	id   string
	path string
}

func (d *sockDevice) ID() string                                  { return d.id }
func (d *sockDevice) Name() string                                { return d.id }
func (d *sockDevice) Transport() ctap.TransportKind               { return ctap.TransportHID }
func (d *sockDevice) Open(_ context.Context) (*ctap.Client, error) { return ctap.New(&sockTransport{path: d.path}), nil }

func init() {
	if sockEnv := strings.TrimSpace(os.Getenv("SSH_SK_TEST_SOCK")); sockEnv != "" {
		var devs []sshsk.Device
		for i, p := range strings.Split(sockEnv, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			devs = append(devs, &sockDevice{
				id:   fmt.Sprintf("virtual-sock-%d:%s", i, p),
				path: p,
			})
		}
		sshsk.Register(sshsk.NewProvider(sshsk.WithDevices(devs...)))
		return
	}

	auth := ctaptest.New()
	c := ctap.New(&memTransport{auth: auth})
	if err := c.SetPIN(context.Background(), []byte("123456")); err != nil {
		panic(err)
	}
	sshsk.Register(sshsk.NewProvider(sshsk.WithDevices(&memDevice{
		id:   "virtual-ctap-0",
		auth: auth,
	})))
}

func main() {}
