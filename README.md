# Linux-id

Linux-id is FIDO token implementation for Linux that protects the token keys by using your system's TPM. linux-id uses Linux's [uhid](https://github.com/psanford/uhid) facility to emulate a USB HID device so that it is properly detected by browsers.

## Setup


```bash
curl -O https://raw.githubusercontent.com/matejsmycka/linux-id/refs/heads/main/install.sh
chmod +x install.sh
# Read what the script does before running it
./install.sh
```

To use fingerprint authentication, install with `--auth fprintd`.

```bash
./install.sh --auth fprintd
```

### Non-official

#### AUR

If you're using an Arch-based system, you can install linux-id from the AUR.
```bash
yay -Syy linux-id
```

[https://aur.archlinux.org/packages/linux-id](https://aur.archlinux.org/packages/linux-id)

#### Fedora

[![Copr build status](https://copr.fedorainfracloud.org/coprs/hamishw96/linux-id/package/linux-id/status_image/last_build.png)](https://copr.fedorainfracloud.org/coprs/hamishw96/linux-id/package/linux-id/)

On Fedora systems, you can use COPR to install linux-id:
``` bash
sudo dnf copr enable hamishw96/linux-id
sudo dnf install linux-id
```
By default, linux-id uses pinentry for presence confirmation. To use fingerprint
authentication via fprintd instead:

1. Ensure a fingerprint is enrolled: `fprintd-enroll`
2. Override the systemd service command: `systemctl --user edit linux-id.service`
3. Add the following lines:
```
[Service]
ExecStart=
ExecStart=/usr/bin/linux-id --auth fprintd
```
4. Restart the service: `systemctl --user restart linux-id.service`

https://copr.fedorainfracloud.org/coprs/hamishw96/linux-id/


## Test

You can test the installation by visiting [https://demo.yubico.com/webauthn-technical/registration](https://demo.yubico.com/webauthn-technical/registration) and follow fido token enroll and authentication steps.

## TPM-FIDO

This project is a fork of Psanford's [tpm-fido](https://github.com/psanford/tpm-fido) project.
However, after a discussion with the author, I have decided to create a new repository to better reflect the changes I have made.

### Differences

- This project aims to be more accessible to average users.
- I have updated old methods according to the latest Go standards.
- Old dependencies (e.g. pinetry) were replaced with updated ones.
- UX improvements.
- CTAP2 (biometric) support.

## CTAP2 / Passkeys

linux-id supports CTAP2 in addition to CTAP1/U2F, enabling passkey registration and authentication.

Use `--auth fprintd` for fingerprint authentication (sets UV flag, required by some sites); the default `pinentry` mode shows a click dialog but does not set UV.

To use fingerprint authentication, run:

```bash
./linux-id --auth fprintd
```

`fprintd` must be installed and your fingerprint enrolled via `fprintd-enroll`.

### Resident credentials

When a site requests `rk=true` (resident key), linux-id stores the credential locally at `~/.config/linux-id/creds.json`.

### Testing without user confirmation

`--insecure-skip-presence` makes both CTAP1/U2F and CTAP2 operations answer
without pinentry or fprintd. It is insecure: any site can register or
authenticate without a user gesture. Use it only on a test machine.

```bash
./linux-id --insecure-skip-presence
```

### Hardware attestation (TPM)

By default `MakeCredential` returns `fmt: "none"`. linux-id can instead return a
CTAP2 `tpm` attestation statement backed by a TPM-resident AIK and a
Microsoft-issued AIK certificate.

1. Provision the AIK with [akcli](https://github.com/google/security-research/tree/master/pocs/bios/tpm-carte-blanche/cmd/akcli):

   ```bash
   git clone https://github.com/google/security-research
   cd security-research/pocs/bios/tpm-carte-blanche
   go build ./cmd/akcli
   sudo ./akcli
   ```

   `akcli` talks to Microsoft's AIK SCEP service, creates the AIK in the TPM,
   and writes `xxxxxxxx.aik` containing the AIK template and certificate. The
   AIK private key stays in the TPM.

2. Build the certificate chain. The AIK certificate's issuer is the per-TPM
   Microsoft intermediate; the root is `Microsoft TPM Root Certificate
   Authority 2014`, which is the Windows Hello Hardware root in FIDO MDS.

   ```bash
   jq -r .Certificate xxxxxxxx.aik | base64 -d > aik.der
   openssl x509 -inform DER -in aik.der -out aik.pem

   # Get the CA bundle from the AIK service. The key id is in the AIK
   # certificate's issuer (CN=IFX-KEYID-...):
   # https://ifx-keyid-<keyid>.microsoftaik.azure.net/templates/Aik/scep?operation=GetCACertChain&message=default
   curl ... -o aik-ca.p7b
   openssl pkcs7 -inform DER -in aik-ca.p7b -print_certs -out aik-ca.pem

   cat aik.pem aik-ca.pem > aik-chain.pem
   ```

3. Run linux-id with the AIK and chain:

   ```bash
   ./linux-id --aik-file xxxxxxxx.aik --ak-chain aik-chain.pem
   ```

`MakeCredential` then returns `ver`, `alg`, `x5c`, `sig`, `certInfo`, and
`pubArea`. Some relying-party libraries (notably Yubico's
`java-webauthn-server`, used by Shibboleth) pass `attStmt.sig` directly to
Java's `Signature.verify` instead of parsing the spec-mandated
`TPMT_SIGNATURE` structure. Add `--tpm-raw-signature` for those verifiers to
emit the raw RSA/ECDSA signature. The default remains the spec-shaped
`TPMT_SIGNATURE`.

The AAGUID defaults to `08987058-cadc-4b81-b6e1-30de50dcbe96`
(Windows Hello Hardware);
linux-id uses the AIK certificate's `id-fido-gen-ce-aaguid` extension when
present, and `--aaguid` overrides it.

Caveats:

- `akcli` and Microsoft's AIK SCEP service are intended for Windows Device
  Health Attestation, not FIDO. This provisioning path is unsupported and may
  change or be blocked.
- The Microsoft AIK certificate has the TCG AIK EKU and TPM SAN, but usually no
  FIDO `id-fido-gen-ce-aaguid` extension. Relying parties that require that
  extension may reject the attestation.
- The Windows Hello Hardware metadata advertises RS256 credentials, while
  linux-id registers ES256 credentials. A strict relying party may reject that
  mismatch.
- The AIK certificate is bound to this TPM and expires; re-run `akcli` and
  update the chain when needed.
- Without `--aik-file`, linux-id keeps returning `fmt: "none"`.

## Future work

- [ ] Add to linux distro package managers

##  Implementation details

linux-id uses the TPM 2.0 API. The overall design is as follows:

On registration linux-id generates a new P256 primary key under the Owner hierarchy on the TPM. To ensure that the key is unique per site and registration, linux-id generates a random 20 byte seed for each registration. The primary key template is populated with unique values from a sha256 hkdf of the 20 byte random seed and the application parameter provided by the browser.

A signing child key is then generated from that primary key. The key handle returned to the caller is a concatenation of the child key's public and private key handles and the 20 byte seed.

On an authentication request, linux-id will attempt to load the primary key by initializing the hkdf in the same manner as above. It will then attempt to load the child key from the provided key handle. Any incorrect values or values created by a different TPM will fail to load.

## Dependencies

linux-id requires `pinentry` to be available on the system. If you have gpg installed you most likely already have `pinentry`.

For fingerprint authentication (`--auth fprintd`), `fprintd` must be installed and running.

## Pinentry configuration

By default, linux-id tries to find an appropriate pinentry GUI client by checking for various common pinentry implementations. If you encounter issues with pinentry dialogs not appearing or the automatically selected pinentry doesn't work well in your environment, you can specify a specific pinentry binary using the `PINENTRY_PATH` environment variable:

```bash
# Set a specific pinentry program
PINENTRY_PATH=/usr/bin/pinentry-qt5 ./linux-id
```

You can typically find installed pinentry programs by running `ls /usr/bin/pinentry*`.

## Contributing

Please feel free to open an issue or PR if you have any suggestions or improvements.

