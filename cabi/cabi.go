// Package cabi bridges [github.com/smartcard-go/ssh-sk-provider] to OpenSSH's
// Security Key C middleware ABI (sk-api.h, SSH_SK_VERSION_MAJOR 0x000a0000).
//
// Import this package for its side effects in a main package and compile with
// -buildmode=c-shared to produce a loadable SSH_SK_PROVIDER library.
package cabi

/*
#include "sk_bridge.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"unsafe"

	sshsk "github.com/smartcard-go/ssh-sk-provider"
)

func copyInBytes(ptr *C.uint8_t, n C.size_t) []byte {
	if ptr == nil || n == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(ptr), C.int(n))
}

func parseOptions(cOpts **C.struct_sk_option) []sshsk.SKOption {
	if cOpts == nil {
		return nil
	}
	var out []sshsk.SKOption
	for i := C.size_t(0); ; i++ {
		opt := C.sk_option_at(cOpts, i)
		if opt == nil {
			break
		}
		var name, val string
		if opt.name != nil {
			name = C.GoString(opt.name)
		}
		if opt.value != nil {
			val = C.GoString(opt.value)
		}
		out = append(out, sshsk.SKOption{
			Name:     name,
			Value:    val,
			Required: opt.required != 0,
		})
	}
	return out
}

func dupBytesToC(b []byte) (*C.uint8_t, C.size_t, bool) {
	if len(b) == 0 {
		return nil, 0, true
	}
	ptr := C.sk_c_dup_bytes(unsafe.Pointer(&b[0]), C.size_t(len(b)))
	if ptr == nil {
		return nil, 0, false
	}
	return (*C.uint8_t)(ptr), C.size_t(len(b)), true
}

//export go_sk_api_version
func go_sk_api_version() C.uint32_t {
	return C.uint32_t(sshsk.VersionMajor)
}

//export go_sk_enroll
func go_sk_enroll(
	alg C.uint32_t,
	challenge *C.uint8_t, challengeLen C.size_t,
	application *C.char,
	flags C.uint8_t,
	pin *C.char,
	options **C.struct_sk_option,
	enrollResponse **C.struct_sk_enroll_response,
) C.int {
	if enrollResponse == nil {
		return C.int(sshsk.ErrGeneral)
	}
	*enrollResponse = nil

	var appStr string
	if application != nil {
		appStr = C.GoString(application)
	}
	var pinBytes []byte
	if pin != nil {
		pinBytes = []byte(C.GoString(pin))
		defer clear(pinBytes)
	}

	resp, err := sshsk.Registered().Enroll(
		context.Background(),
		uint32(alg),
		copyInBytes(challenge, challengeLen),
		appStr,
		uint8(flags),
		pinBytes,
		parseOptions(options),
	)
	if err != nil {
		return C.int(sshsk.Code(err))
	}

	cResp := C.sk_alloc_enroll_response()
	if cResp == nil {
		return C.int(sshsk.ErrGeneral)
	}
	cResp.flags = C.uint8_t(resp.Flags)

	var ok bool
	if cResp.public_key, cResp.public_key_len, ok = dupBytesToC(resp.PublicKey); !ok {
		C.sk_free_enroll_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}
	if cResp.key_handle, cResp.key_handle_len, ok = dupBytesToC(resp.KeyHandle); !ok {
		C.sk_free_enroll_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}
	if cResp.signature, cResp.signature_len, ok = dupBytesToC(resp.Signature); !ok {
		C.sk_free_enroll_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}
	if cResp.attestation_cert, cResp.attestation_cert_len, ok = dupBytesToC(resp.AttestationCert); !ok {
		C.sk_free_enroll_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}
	if cResp.authdata, cResp.authdata_len, ok = dupBytesToC(resp.AuthData); !ok {
		C.sk_free_enroll_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}

	*enrollResponse = cResp
	return 0
}

//export go_sk_sign
func go_sk_sign(
	alg C.uint32_t,
	data *C.uint8_t, dataLen C.size_t,
	application *C.char,
	keyHandle *C.uint8_t, keyHandleLen C.size_t,
	flags C.uint8_t,
	pin *C.char,
	options **C.struct_sk_option,
	signResponse **C.struct_sk_sign_response,
) C.int {
	if signResponse == nil {
		return C.int(sshsk.ErrGeneral)
	}
	*signResponse = nil

	var appStr string
	if application != nil {
		appStr = C.GoString(application)
	}
	var pinBytes []byte
	if pin != nil {
		pinBytes = []byte(C.GoString(pin))
		defer clear(pinBytes)
	}

	resp, err := sshsk.Registered().Sign(
		context.Background(),
		uint32(alg),
		copyInBytes(data, dataLen),
		appStr,
		copyInBytes(keyHandle, keyHandleLen),
		uint8(flags),
		pinBytes,
		parseOptions(options),
	)
	if err != nil {
		return C.int(sshsk.Code(err))
	}

	cResp := C.sk_alloc_sign_response()
	if cResp == nil {
		return C.int(sshsk.ErrGeneral)
	}
	cResp.flags = C.uint8_t(resp.Flags)
	cResp.counter = C.uint32_t(resp.Counter)

	var ok bool
	if cResp.sig_r, cResp.sig_r_len, ok = dupBytesToC(resp.SigR); !ok {
		C.sk_free_sign_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}
	if cResp.sig_s, cResp.sig_s_len, ok = dupBytesToC(resp.SigS); !ok {
		C.sk_free_sign_response(cResp)
		return C.int(sshsk.ErrGeneral)
	}

	*signResponse = cResp
	return 0
}

//export go_sk_load_resident_keys
func go_sk_load_resident_keys(
	pin *C.char,
	options **C.struct_sk_option,
	rksOut ***C.struct_sk_resident_key,
	nrksOut *C.size_t,
) C.int {
	if rksOut == nil || nrksOut == nil {
		return C.int(sshsk.ErrGeneral)
	}
	*rksOut = nil
	*nrksOut = 0

	var pinBytes []byte
	if pin != nil {
		pinBytes = []byte(C.GoString(pin))
		defer clear(pinBytes)
	}

	rks, err := sshsk.Registered().LoadResidentKeys(
		context.Background(),
		pinBytes,
		parseOptions(options),
	)
	if err != nil {
		return C.int(sshsk.Code(err))
	}
	if len(rks) == 0 {
		return 0
	}

	arr := C.sk_alloc_rk_array(C.size_t(len(rks)))
	if arr == nil {
		return C.int(sshsk.ErrGeneral)
	}

	for i, rk := range rks {
		cRK := C.sk_alloc_rk()
		if cRK == nil {
			C.sk_free_rk_array(arr, C.size_t(len(rks)))
			return C.int(sshsk.ErrGeneral)
		}
		C.sk_rk_array_set(arr, C.size_t(i), cRK)

		cRK.alg = C.uint32_t(rk.Alg)
		cRK.slot = C.size_t(rk.Slot)
		cRK.flags = C.uint8_t(rk.Flags)
		cRK.key.flags = C.uint8_t(rk.Key.Flags)
		cRK.application = C.CString(rk.Application)

		var ok bool
		if cRK.key.public_key, cRK.key.public_key_len, ok = dupBytesToC(rk.Key.PublicKey); !ok {
			C.sk_free_rk_array(arr, C.size_t(len(rks)))
			return C.int(sshsk.ErrGeneral)
		}
		if cRK.key.key_handle, cRK.key.key_handle_len, ok = dupBytesToC(rk.Key.KeyHandle); !ok {
			C.sk_free_rk_array(arr, C.size_t(len(rks)))
			return C.int(sshsk.ErrGeneral)
		}
		if cRK.user_id, cRK.user_id_len, ok = dupBytesToC(rk.UserID); !ok {
			C.sk_free_rk_array(arr, C.size_t(len(rks)))
			return C.int(sshsk.ErrGeneral)
		}
	}

	*rksOut = arr
	*nrksOut = C.size_t(len(rks))
	return 0
}
