package sshsk

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/smartcard-go/ctap"
)

// raceDevices executes fn concurrently across all candidate devices.
// The first device to succeed cancels raceCtx immediately so losing USB HID
// authenticators receive CTAPHID_CANCEL and stop blinking cleanly.
func raceDevices[T any](
	ctx context.Context,
	devs []Device,
	fn func(context.Context, Device) (T, error),
) (T, error) {
	var zero T
	if len(devs) == 0 {
		return zero, ErrDeviceNotFound
	}
	if len(devs) == 1 {
		return fn(ctx, devs[0])
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		val T
		err error
	}
	ch := make(chan result, len(devs))

	var wg sync.WaitGroup
	for _, dev := range devs {
		wg.Add(1)
		go func(d Device) {
			defer wg.Done()
			v, err := fn(raceCtx, d)
			if err == nil {
				cancel()
			}
			ch <- result{val: v, err: err}
		}(dev)
	}

	go func() {
		wg.Wait()
		close(ch)
	}()

	var bestErr error
	for res := range ch {
		if res.err == nil {
			// Wait for losing goroutines to send CTAPHID_CANCEL & close handles
			// cleanly before returning (bounded so a slow device can't stall us).
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(250 * time.Millisecond):
			}
			return res.val, nil
		}
		bestErr = pickMoreSpecificError(bestErr, res.err)
	}
	if bestErr == nil {
		bestErr = ErrDeviceNotFound
	}
	return zero, bestErr
}

func pickMoreSpecificError(prev, next error) error {
	if prev == nil {
		return next
	}
	priority := func(err error) int {
		switch Code(err) {
		case int(ErrPINRequired):
			return 5
		case int(ErrCredentialExists):
			return 4
		case int(ErrUnsupported):
			return 3
		case int(ErrGeneral):
			return 2
		default:
			return 1 // ErrDeviceNotFound
		}
	}
	if priority(next) > priority(prev) {
		return next
	}
	return prev
}

// probeSigningCandidates silently probes each authenticator with up=false and
// AllowList=[keyHandle] so authenticators that definitely do not recognize
// keyHandle are filtered out without flashing for user touch.
func (p *Provider) probeSigningCandidates(
	ctx context.Context,
	devs []Device,
	application string,
	keyHandle []byte,
) []Device {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	keep := make([]bool, len(devs))
	var wg sync.WaitGroup
	zeroHash := make([]byte, 32)

	for i, dev := range devs {
		wg.Add(1)
		go func(idx int, d Device) {
			defer wg.Done()
			client, err := d.Open(probeCtx)
			if err != nil {
				return
			}
			defer func() { _ = client.Close() }()

			_, err = client.GetAssertion(probeCtx, ctap.GetAssertionRequest{
				RPID:           application,
				ClientDataHash: zeroHash,
				AllowList:      []ctap.CredentialDescriptor{{Type: "public-key", ID: keyHandle}},
				Options:        map[string]bool{"up": false},
			})
			if err == nil {
				keep[idx] = true
				return
			}
			var se ctap.StatusError
			if errors.As(err, &se) {
				switch byte(se) {
				case ctap.StatusNoCredentials, ctap.StatusInvalidCredential:
					// This authenticator definitely does not own keyHandle.
					return
				}
			}
			// Any other response (e.g. StatusPINRequired, StatusUPRequired) means
			// the authenticator may still own keyHandle once PIN/touch is given.
			keep[idx] = true
		}(i, dev)
	}
	wg.Wait()

	var matched []Device
	for i, ok := range keep {
		if ok {
			matched = append(matched, devs[i])
		}
	}
	return matched
}
