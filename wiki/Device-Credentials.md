# Signed reports

Every device normally sends its reports with the same shared passphrase, so anyone who has it can send a report as any serial number. With signed reports, each device also signs each report with a private key only it holds, and the server remembers which key belongs to which serial number.

It is off by default. It needs no extra server, proxy or cloud service, and nothing in it depends on a particular MDM or directory.

## Stages

`DEVICE_CREDENTIALS` sets the stage for the whole site. Move forward one stage at a time.

| Value | What happens to a report |
|---|---|
| `off` (default) | Signature headers are ignored. Nothing is recorded. The passphrase works as before. |
| `record` | Signatures are checked and keys remembered. **Nothing is enforced**: whatever would be accepted without a signature is accepted, a bad signature is only noted. |
| `enforce` | A serial number that has signed for `DEVICE_ENFORCE_AFTER_DAYS` days must keep signing. Every other serial number is treated as in `record`, so devices that have not been updated keep reporting. |
| `require` | Every report must be signed. Devices that do not sign are refused. Choose this only when the report shows none left. |

`record` adds no protection, because an attacker leaves the signature off. `enforce` protects each device from the day it becomes enforced.

While a serial number has no key that more than the passphrase vouches for, the count of days starts again whenever an unsigned or badly signed report is accepted for it. Once it has one (a certificate, a key an admin approved, or a key vouched for by another), such a report is only noted as its last problem (`unsigned_report` or the reason) and the count goes on, so the holder of the passphrase cannot keep the device from being enforced. A self-made key trusted on first use does not count, so under `first-use` a device that still sends unsigned reports never becomes enforced. With a very small number of days that protection is thin: at `0`, whoever signs first for a device that has not been updated locks it out. Keep it at several days.

In `off` and `record`, signing never costs a report: if checking a signature fails (the database upgrade did not run, a query fails), the report is stored exactly as without signing, the failure is logged at most every five minutes, and `/api/v1/health` shows whether the upgrade ran. A request with nothing but a signature is still refused. Under `enforce` and `require` such a failure is an error and the client sends the report again. The serial number and the `Idempotency-Key` are handled as without signing in `off` and `record`; `enforce` and `require` store a report under the existing spelling of its serial number and keep each serial number's idempotency keys apart.

Before `enforce` or `require`, look for anything else that posts reports for your devices without signing (scripts, manual client runs by a user who cannot read the key). Once a serial number is enforced those are refused.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `DEVICE_CREDENTIALS` | `off` | The stage, above. |
| `DEVICE_ENFORCE_AFTER_DAYS` | `7` | Days of signing before `enforce` applies to a serial number. `0` means from the first signed report. |
| `DEVICE_KEY_APPROVAL` | `off` | Keys the client made itself, with no certificate behind them: `off`, `manual` (an admin approves each) or `first-use` (the first one seen for a serial number is trusted). |
| `DEVICE_TRUST_FILE` / `DEVICE_TRUST_JSON` | none | The certificate issuers you trust, as a file or inline. |
| `DEVICE_CLOCK_SKEW_SECONDS` | `900` | How far the device's clock may be from the server's. |
| `DEVICE_SERVER_NAMES` | none | Host names clients use for this server, comma separated. When set, a report signed for another server is refused, so it cannot be passed on. |

On the client there is one setting, `DeviceIdentity`: `off` (default), `key`, or the common name of a certificate issuer. With an issuer name, the client uses that certificate and also sends its own key; if the certificate is missing or unusable it signs with its own key.

A setting that would not do what it says (a bad value, trust list or certificate) stops the API at startup under `enforce` and `require`. Under `record`, or with an unknown stage, the error is logged and signing is turned off; check `GET /api/v1/admin/device-credentials/status`. Under `off` none of these settings is read.

## The trust list

One entry per issuer. Nothing is built in.

```json
[{ "name": "site-ca",
   "ca_certificates": ["/etc/reportmate/site-issuing-ca.pem"],
   "identity": "subject:CN",
   "identity_is": "serial",
   "require": {},
   "revocation_list": null }]
```

- `ca_certificates`: the CA that signs the device certificates themselves (the issuing CA, not only its root), as paths or PEM text. Several may be listed, so a CA can be replaced.
- `identity`: the certificate field that names the device: `subject:CN`, `subject:serialNumber`, `san:dns`, `san:uri` or `extension:<oid>`.
- `identity_is`: `serial` if that field holds the serial number (the certificate alone then says which device it is), otherwise `device-id`.
- `require`: fields that must have these values. A GUID stored as 16 bytes can be written as a GUID. **If your CA also issues certificates to anybody else's devices, this is what keeps theirs out.**
- `revocation_list`: optional. A CRL file, or a list of files, read again when they change. A file may hold several PEM lists.
  - **With it, revocation fails closed.** Every CA in the entry needs a list it signed, or the API does not start. A certificate is refused when it is on the list, and also (`device_revocation_unavailable`) while there is no list signed by its CA that is still current: the file is gone or unreadable, the signature is bad, or the list's next update time has passed. Under `record` this only shows as the device's last problem. Publish a new list well before the old one expires, or enforced devices stop reporting.
  - **Without it, nothing is checked against the CA.** A certificate stays good until it expires, and `revoke` is how to stop one sooner.
  - A CA listed only so that it can be retired needs a list too.
  - Give complete lists. A delta or partitioned list is refused.

A certificate must be in date, be signed with SHA-256 or stronger, be marked for client authentication, and not be a CA. Keys may be RSA of 2048 to 4096 bits or ECDSA P-256.

## Which key belongs to which serial number

- The first key accepted for a serial number is trusted, when the report also carries the passphrase (or a certificate names the serial number itself). A self-made key also needs `DEVICE_KEY_APPROVAL=first-use`.
- A renewed certificate from the same issuer with the same identity replaces the old one without asking.
- A device that signs with a certificate and its own key at once has both trusted, so it can fall back from one to the other. If only one of them is already trusted, it vouches for the other. A second key only counts beside a certificate.
- Any other key for a serial number that already has or had one waits for an admin, and is listed under ingest failures as `device_key_changed`. Up to five self-made keys and five certificate keys wait per serial number: the first claim stays, and of the rest the ones heard from least recently are dropped, so a device that keeps reporting is listed again.
- A key answers for one serial number only.
- A key that comes back in a certificate naming another identity is refused (`device_identity_changed`); release the serial number to enroll it again. Renaming a trust entry or changing its `identity` field does this to every certificate enrolled under it.
- A certificate that has been replaced by a renewal does not take its place back.
- A key is accepted only in the form it was enrolled in: one trusted through a certificate needs that certificate, and a self-made key is not accepted inside a certificate later.

**The limit of first use.** Until a device has signed, someone who holds the passphrase can sign for its serial number first. What stops that becoming enforcement with a self-made key trusted on first use: the real device's unsigned reports keep the count of days at zero, and once it starts signing, its competing claim holds enforcement back until an admin approves one of them (`contested` in the report). Under `require` the first key wins and the real device waits for approval. The same holder can delay enforcement of a device by sending unsigned or competing reports; both show in the report.

## A device that lost its key

A wiped or re-imaged device signs with a new key. No database editing is needed:

- it comes back by itself when its certificate names the same identity from the same issuer, or when it kept its own key and that vouches for the new certificate;
- otherwise approve the waiting key (`approve`), or release the serial number (`release`), after which it starts over as a device never seen.

Deleting a device also forgets its keys, unless signing is off at the time.

## Admin calls

All under `/api/v1/admin/device-credentials`, needing an admin sign-in or admin API key.

| Call | Does |
|---|---|
| `GET /status` | The stage configured and in effect, why signing was turned off if it was, and whether the database upgrade ran. Reads no table. |
| `GET /report` | The stage, whether anything is enforced, and for each device: whether it signs, whether it must, since when, waiting keys and the last problem. |
| `GET` (no suffix) | Every key, with its serial number, issuer and status. |
| `POST /approve` `{"fingerprint"}` | Trust a key for the serial number it claimed, in place of the others. A revoked key is refused unless `"overrideRevocation": true` is sent, which lifts the revocation and is logged. |
| `POST /revoke` `{"fingerprint"}` or `{"serialNumber"}`, optional `reason` | Stop trusting that key, and every key it endorsed, and every key those endorsed. The answer lists them (`alsoRevoked`) and what the serial number still trusts (`stillApproved`). Takes effect on the next report. An enforced serial number stays enforced. |
| `POST /release` `{"serialNumber"}` | Forget the serial number's keys and history. Revoked keys stay revoked. |

A key trusted on another key's word (a second key, or a certificate its device's own key vouched for) is revoked with that key, whether an admin revokes it or its CA's revocation list does. A renewed certificate from the same issuer with the same identity stands on the CA's word, and takes over the keys the old one endorsed, so revoking a superseded certificate does not cost them. A key that was vouched for by a certificate is also refused while that certificate's CA cannot be checked: the CA is no longer listed or is out of date, or its revocation list is not current. Approving the key makes it stand on the admin's word instead. A certificate that has expired drops off most revocation lists, so revoke by hand a key whose voucher you no longer trust. After a suspected compromise, check `stillApproved` or revoke by serial number.

A retired device should be archived or revoked. Where certificates carry no revocation address, `revoke` is the only revocation the server knows of.

## Setups

Vendor variable names below are from vendor documentation or third parties. Check them in your own console.

| Setup | Server | Client `DeviceIdentity` |
|---|---|---|
| Nothing (small or self-hosted) | `DEVICE_KEY_APPROVAL=first-use` or `manual` | `key` |
| Your own CA, or AD auto-enrollment | Trust the issuing CA; identity is wherever you put the serial number or a device name | the CA's common name |
| Jamf Pro, Kandji, Mosyle, Workspace ONE, MicroMDM, NanoMDM | A SCEP or certificate profile (computer level, apps allowed to use the key) with the serial number in the subject: trust that CA, `identity_is: serial` | the CA's common name |
| Intune, Windows | See below | `Microsoft Intune MDM Device CA` |
| Intune, Mac with the Intune agent | See below | `Microsoft Intune MDM Agent CA` |
| Intune, Mac without the agent; directory-joined with no MDM | `DEVICE_KEY_APPROVAL=first-use` or `manual` | `key` |

### Intune

Windows computers have a certificate from the MDM enrollment; Macs with the Intune management agent have one from the agent. Export the issuing CA from an enrolled computer (Windows: the Intermediate Certification Authorities store; Mac: the System keychain) and list it. Both carry the tenant id in extension `1.2.840.113556.5.14`. Requiring your own tenant id is mandatory here: assume the same CA serves other organisations.

```json
[{ "name": "intune-windows",
   "ca_certificates": ["/etc/reportmate/intune-mdm-device-ca.pem"],
   "identity": "subject:CN", "identity_is": "device-id",
   "require": { "extension:1.2.840.113556.5.14": "00000000-0000-0000-0000-000000000000" } },
 { "name": "intune-mac-agent",
   "ca_certificates": ["/etc/reportmate/intune-mdm-agent-ca.pem"],
   "identity": "subject:CN", "identity_is": "device-id",
   "require": { "extension:1.2.840.113556.5.14": "00000000-0000-0000-0000-000000000000" } }]
```

These are not interfaces Microsoft supports for other software:

- **The Mac agent certificate is borrowed.** Microsoft does not document other software using its key. An agent update can change or remove it. The client then signs with its own key, which the server already trusts if the client had sent it beside the certificate at least once. On a Mac, any local user may be able to use the agent's key, and so report as that Mac.
- The Mac MDM enrollment certificate itself cannot be used: macOS lets only Apple's programs use its key.
- The extension numbers and these CAs can change without notice. Intune certificates carry no revocation address.

## Limits

- With `DEVICE_SERVER_NAMES` unset, a signed report can be passed on to another server.
- A trust entry without a tenant requirement in `require` accepts any tenant of a CA that several organisations share.
- Only reports (`POST /api/v1/events`) are signed. Other writes the passphrase allows, such as inventory state and archiving a device, are not.
- Under `record` and `enforce`, a serial number that has not yet signed can be claimed by whoever signs for it first; see the limit of first use above.
- Someone with the passphrase can fill a serial number's list of waiting keys with junk, and a waiting claim holds enforcement back.

## The protocol

The client adds these headers to the report it already sends:

| Header | Content |
|---|---|
| `X-Device-Certificate` or `X-Device-Key` | The certificate, or the public key, DER in base64 |
| `X-Device-Signature` | The signature in base64 |
| `X-Device-Backup-Key`, `X-Device-Backup-Signature` | The second key (always a bare public key), signing the same text |
| `X-Device-Timestamp` | Unix time in seconds |
| `X-Device-Nonce` | 16 to 64 random characters |
| `X-Device-Server` | The host name the client sent to |
| `X-Device-Serial` | The serial number (already sent) |

The signed text is these lines joined with a line feed, with no line feed at the end. Both keys sign the same text:

```
ReportMate-Signature-v3
POST
/api/v1/events
<SHA-256 of the body exactly as sent, after compression, lower case hex>
<Content-Encoding, lower case, or identity>
<Idempotency-Key, or an empty line>
<serial number, trimmed, upper case>
<timestamp>
<nonce>
<server, lower case>
<SHA-256 of the signing certificate or public key, DER, lower case hex>
<SHA-256 of the second public key, DER, lower case hex, or none>
<X-Device-Problem, or none>
```

Because each key's hash is in the text, neither can be swapped, added or removed on the way. A second key is trusted only when the first signature names it and the second key has signed too.

Every header the server acts on is covered: the certificate or key, the second key, the timestamp, nonce, server, serial number, `Content-Encoding`, `Idempotency-Key` and `X-Device-Problem`. The two signature headers are the signatures themselves. `X-Device-Uuid`, `X-Device-Name`, `X-Platform` and `X-Client-Version` only label rejected check-ins in the failure list, and are not signed. The passphrase and API key headers authenticate on their own.

`X-Device-Problem` says what went wrong on the client: it cannot sign (`no_key`, `signing_failed`), or it found a key somebody else had made or a file that is not a key, set it aside and made another (`untrusted_key_replaced`). On a report signed by a trusted key it is shown as `client_<label>`. Anywhere else, including from a client that cannot sign at all, it is only a hint: shown as `unverified_client_<label>` beside whatever the server itself found, and it never changes what is enforced. A replaced key is also listed under ingest failures as `device_key_replaced`, because the last problem is overwritten by the next report. A server that kept the replaced-key label answers with `X-Device-Problem-Recorded: untrusted_key_replaced`, and the client keeps saying it until it sees that answer. A server with signing `off` ignores the label and does not answer it, so nothing is lost by a client being set up first.

Only version 3 of the signed text is accepted. No client that signed an earlier version was released, so there is nothing to carry over: such a signature is treated like any other bad one (noted in `record`, refused once a serial number is enforced or under `require`).

RSA signatures are PKCS #1 v1.5 with SHA-256; ECDSA signatures are SHA-256 in DER form. The algorithm follows from the key. A signature is accepted once, inside the clock window. It does not use TLS client certificates, so any reverse proxy or load balancer can stay in front; its request header limit must fit two certificates (8 KB per header line is enough), and it must pass the request body through unchanged.

A signature from a trusted key can send reports and nothing else.
