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

By default `MakeCredential` returns `fmt: "none"`. linux-id can instead return
a CTAP2 `tpm` attestation statement backed by a TPM-resident AIK and a
certificate chain that validates against the Windows Hello root in FIDO MDS.

#### 1. Provision the AIK

Use [42wim/akcli](https://github.com/42wim/akcli), a fork of Google's
`tpm-carte-blanche` client with the fixes needed for Microsoft's current AIK
service:

```bash
git clone https://github.com/42wim/akcli
cd akcli
go build ./cmd/akcli
./provision-aik.sh
```

`provision-aik.sh`:

- creates an AIK in the TPM,
- enrolls it with Microsoft's AIK SCEP service,
- fetches the Microsoft intermediate certificate for that TPM, and
- writes `~/.config/linux-id/aik.json` and
  `~/.config/linux-id/aik-chain.pem`.

It needs `jq`, `openssl`, `curl`, network access to
`*.microsoftaik.azure.net`, and access to `/dev/tpmrm0`. Set `AKCLI` or
`AIK_FILE` to override its inputs. The AIK private key stays in the TPM; the
`.aik` file contains only the public template and certificate.

The AIK certificate is bound to the TPM that generated it. Generate a new one
on each machine; do not copy it between TPMs.

#### 2. Run linux-id

```bash
./linux-id --aik-file ~/.config/linux-id/aik.json \
           --ak-chain ~/.config/linux-id/aik-chain.pem
```

Add `--auth fprintd` if you use fingerprint authentication. For Yubico
`java-webauthn-server` / Shibboleth, add `--tpm-raw-signature` (see
Troubleshooting below).

`MakeCredential` then returns `ver`, `alg`, `x5c`, `sig`, `certInfo`, and
`pubArea` with `fmt: "tpm"`. Without `--aik-file`, linux-id keeps returning
`fmt: "none"`.

#### How it works

`akcli` creates a TPM-resident AIK and sends the EK certificate chain plus a
`TPM2_CertifyCreation` / `TPM2_ActivateCredential` proof to Microsoft's AIK
SCEP service. Microsoft's CA issues the AIK certificate under
`Microsoft TPM Root Certificate Authority 2014`. That root is the Windows
Hello Hardware root in FIDO MDS.

linux-id then uses `TPM2_Certify` with the AIK to sign the credential key's
`certInfo`, and includes the Microsoft-signed AIK plus its intermediate in
`x5c`. The AAGUID defaults to
`08987058-cadc-4b81-b6e1-30de50dcbe96` (Windows Hello Hardware); linux-id
uses the certificate's `id-fido-gen-ce-aaguid` extension when present, and
`--aaguid` overrides it.

#### Troubleshooting

- `SubjectKeyId not 20 bytes` from the stock Google `akcli`: use the
  `42wim/akcli` fork, which accepts the current Microsoft RA certificate.
- `Failed to verify signature` from Yubico/Shibboleth: add
  `--tpm-raw-signature`. Yubico passes `attStmt.sig` directly to Java's
  `Signature.verify` and does not strip the spec's `TPMT_SIGNATURE` header.
  The default remains the spec-shaped `TPMT_SIGNATURE` for other verifiers.
- `ECC key is expected to have "scheme" set to TPM_ALG_NULL`: use a linux-id
  build that includes the credential `pubArea` fix.
- `AIK service ... does not exist` or HTTP 404: Microsoft has no AIK
  authority for that TPM vendor/EK certificate. This is common for some
  Intel PTT / AMD fTPM systems.
- The AIK certificate expires; re-run `./provision-aik.sh` and restart
  linux-id with the new files.

#### Caveats

- `akcli` and Microsoft's AIK SCEP service are intended for Windows Device
  Health Attestation, not FIDO. This provisioning path is unsupported and may
  change or be blocked.
- The Microsoft AIK certificate has the TCG AIK EKU and TPM SAN, but usually
  no FIDO `id-fido-gen-ce-aaguid` extension. Relying parties that require
  that extension may reject the attestation.
- The Windows Hello Hardware metadata advertises RS256 credentials, while
  linux-id registers ES256 credentials. A strict relying party may reject
  that mismatch.
- The AIK certificate is bound to one TPM and expires. Re-run the
  provisioning script when it does, and do not copy the `.aik` file between
  machines.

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

