// Command ssh-sk-provider builds the loadable OpenSSH Security Key middleware
// shared library (libssh_sk_provider.so / .dylib) backed by smartcard-go/ctap.
//
// Build:
//
//	go build -buildmode=c-shared -o libssh_sk_provider.so ./cmd/ssh-sk-provider
//
// Usage:
//
//	export SSH_SK_PROVIDER=/path/to/libssh_sk_provider.so
//	ssh-keygen -t ed25519-sk -O resident -O user=alice
//	ssh-keygen -K -w /path/to/libssh_sk_provider.so
package main

import (
	sshsk "github.com/smartcard-go/ssh-sk-provider"
	_ "github.com/smartcard-go/ssh-sk-provider/cabi"
)

func init() {
	sshsk.Register(sshsk.NewProvider())
}

func main() {}
