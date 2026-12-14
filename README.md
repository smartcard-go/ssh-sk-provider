# ssh-sk-provider

OpenSSH Security Key (`SSH_SK_PROVIDER`) middleware library built in Go 1.27 on top of [`github.com/smartcard-go/ctap`](https://github.com/smartcard-go/ctap) — no `libfido2` required.

## Features

- **Full OpenSSH `sk-api.h` (`SSH_SK_VERSION_MAJOR 0x000a0000`) ABI**: exports `sk_api_version`, `sk_enroll`, `sk_sign`, and `sk_load_resident_keys` via `-buildmode=c-shared`.
- **All OpenSSH FIDO2 key algorithms**: `ed25519-sk` (COSE `EdDSA`), `ecdsa-sk` P-256 (COSE `ES256`), and ECDSA P-384 (COSE `ES384`).
- **USB HID + PC/SC NFC**: discovers and operates FIDO2 security keys over both USB CTAPHID (`smartcard-go/hid`) and ISO/IEC 7816-4 NFC/CCID (`smartcard-go/pcsc`).
- **Parallel multi-key touch racing**: when multiple keys are attached and no explicit device is selected, `sk_enroll` races all keys concurrently and cancels losers (`CTAPHID_CANCEL`) as soon as you touch one; `sk_sign` silently probes with `up=false` first so unrelated keys do not blink.
- **Resident keys & `credProtect`**: enforces OpenSSH's `credProtect` requirement (levels 2/3), duplicate resident credential checks (`SSH_SK_ERR_CREDENTIAL_EXISTS`), PIN / built-in UV verification (`SSH_SK_ERR_PIN_REQUIRED`), and `ssh-keygen -K` discovery filtered to `ssh:` relying parties.

## Build & Usage

```sh
make build
# Produces libssh_sk_provider.so (Linux) or libssh_sk_provider.dylib (macOS)

export SSH_SK_PROVIDER="$PWD/libssh_sk_provider.so"

# Enroll a discoverable Ed25519 key (USB HID or NFC)
ssh-keygen -t ed25519-sk -O resident -O user=alice -O verify-required

# Download resident keys from the authenticator
ssh-keygen -K -w "$SSH_SK_PROVIDER"

# Sign & verify with ssh-keygen -Y (uses SSH_SK_PROVIDER)
ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk -n file document.txt
```

Or configure permanently in `~/.ssh/config`:

```sshconfig
Host *
    SecurityKeyProvider /usr/local/lib/libssh_sk_provider.so
```

Environment variables:

- `SSH_SK_DEVICE`: target a specific authenticator by 0-based index, exact path, or case-insensitive substring (overridden by OpenSSH `-O device=...`).
- `SSH_SK_TRANSPORT`: restrict discovery to `auto` (default), `hid`, or `nfc`.
- `SSH_SK_DEBUG=1`: emit diagnostic logs to stderr.

## Testing

```sh
make test  # CGO_ENABLED=0 pure-Go tests + CGO_ENABLED=1 -race C dlopen & real ssh-keygen E2E
make vet   # Linux, macOS, and Windows vet checks
```
