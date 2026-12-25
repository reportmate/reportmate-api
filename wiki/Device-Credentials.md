# Device credentials

A certificate per device, checked by a reverse proxy, so a report that carries a certificate is accepted only for that device's serial number. Off by default.

## How it works

The MDM gives each device a client-authentication certificate with the serial number in its subject (for Intune: a SCEP profile of type Device, subject `CN={{SerialNumber}}`). A reverse proxy asks for it, verifies it, and passes the result to the API with a secret only the two know.

## API settings

| Setting | Default | Meaning |
|---|---|---|
| `DEVICE_CREDENTIALS` | `off` | `accept` checks a certificate when one is sent; the passphrase keeps working |
| `DEVICE_PROXY_SECRET` | none | required with `accept`; comma-separated while rotating |
| `DEVICE_CERT_SERIAL_ATTRIBUTE` | `CN` | subject attribute holding the serial number |
| `DEVICE_CERT_VERIFY_HEADER` | `X-Client-Cert-Verify` | `SUCCESS` or `NONE` |
| `DEVICE_CERT_SUBJECT_HEADER` | `X-Client-Cert-Subject` | RFC 2253 subject |
| `DEVICE_CERT_FINGERPRINT_HEADER` | `X-Client-Cert-Fingerprint` | SHA-1 or SHA-256 |
| `DEVICE_CERT_NOT_AFTER_HEADER` | `X-Client-Cert-Not-After` | optional second check on expiry |

## nginx

```
ssl_client_certificate /etc/nginx/device-ca.pem;
ssl_crl                /etc/nginx/device-ca.crl;
ssl_verify_client      optional;
ssl_verify_depth       2;

location /api/v1/events {
    proxy_set_header X-Device-Proxy-Secret     "change-me";
    proxy_set_header X-Client-Cert-Verify      $ssl_client_verify;
    proxy_set_header X-Client-Cert-Subject     $ssl_client_s_dn;
    proxy_set_header X-Client-Cert-Fingerprint $ssl_client_fingerprint;
    proxy_set_header X-Client-Cert-Not-After   $ssl_client_v_end;
    proxy_pass http://api:8000;
}
```

Set the same five headers to `""` in every other location that reaches the API. The connection from the proxy to the API must be private or use TLS. A CDN or firewall that ends TLS before this proxy removes the client certificate.

With `ssl_verify_client optional`, nginx itself answers 400 to a certificate that fails verification.

## What is refused

A report is refused when its certificate headers lack the proxy secret (401), or when the certificate is expired, revoked, unreadable, or for another serial number (403), even if the passphrase comes with it. A certificate gives no read access.

In `accept` mode a device can still report with the passphrase alone, so revoking a certificate does not by itself stop that device.

## Admin calls

All need the `admin` scope.

| Call | Does |
|---|---|
| `GET /api/v1/admin/device-credentials/report` | how each device's last report authenticated, and who still uses the passphrase |
| `GET /api/v1/admin/device-credentials` | every certificate accepted, with its serial and revocation |
| `POST /api/v1/admin/device-credentials/revoke` | body: `fingerprint` or `serialNumber`, optional `reason` |
