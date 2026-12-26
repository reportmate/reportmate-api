"""TLS settings shared by the API's database connections and the migrations."""

import os
import ssl

# Amazon's RDS authorities are not in the system trust store. The Dockerfile puts
# their published bundle here; outside the image the file is normally absent.
RDS_CA_BUNDLE = "/usr/local/share/aws-rds/global-bundle.pem"

_OFF = ("false", "0", "no", "disable")


def ssl_context():
    """The ``ssl_context`` pg8000 gets for a database connection.

    ``DB_SSL=false`` turns TLS off (``None``), for a local database without it.
    Only an explicit opt-out in ``DB_SSL_VERIFY`` keeps the connection encrypted
    without checking the certificate (``True``). Otherwise the certificate and
    host name are checked: against ``DB_SSL_ROOT_CERT`` alone when it names a CA
    bundle, else against the system trust store plus the Amazon RDS bundle.
    """
    if os.getenv("DB_SSL", "true").lower() in _OFF:
        return None
    if os.getenv("DB_SSL_VERIFY", "true").lower() in _OFF:
        return True
    root = os.getenv("DB_SSL_ROOT_CERT")
    if root:
        return ssl.create_default_context(cafile=root)
    context = ssl.create_default_context()
    if os.path.isfile(RDS_CA_BUNDLE):
        context.load_verify_locations(cafile=RDS_CA_BUNDLE)
    return context
