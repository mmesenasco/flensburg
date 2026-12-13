#!/bin/sh
# Create a small private CA, a certificate for the feed and one client certificate.
#
#   sh make-feed-certs.sh <feed address> [client name]
#
# <feed address> is the IP address or DNS name consumers use to reach the feed.
# Files are written to ./tls. Copy feed.crt, feed.key and clients-ca.crt to the sensor;
# give clients-ca.crt (to verify the feed) plus <client>.crt and <client>.key to the consumer.
# Keep ca.key offline: it signs new client certificates.
#
# Run it again in the same folder with another client name to add a client (for example
# "console"): the CA and the feed certificate are kept.
#
# The extensions below are needed by strict verifiers such as Python 3.13 and later.
set -eu

ADDR="${1:?usage: make-feed-certs.sh <feed address> [client name]}"
CLIENT="${2:-consumer}"
DAYS_CA=3650
DAYS_LEAF=825

case "$ADDR" in
  *[!0-9.:]*) SAN="DNS:$ADDR" ;;
  *) SAN="IP:$ADDR" ;;
esac

mkdir -p tls && cd tls
umask 077

if [ ! -f ca.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$DAYS_CA" \
    -subj "/CN=flensburg feed CA" -keyout ca.key -out clients-ca.crt \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi

leaf() {  # name, extended key usage, extra extension line
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n'\
'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nextendedKeyUsage=%s\n%s\n' \
    "$2" "$3" > "$1.ext"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
    -keyout "$1.key" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA clients-ca.crt -CAkey ca.key -CAcreateserial \
    -days "$DAYS_LEAF" -out "$1.crt" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}

[ -f feed.crt ] || leaf feed serverAuth "subjectAltName=$SAN"
if [ -f "$CLIENT.crt" ]; then
  echo "$CLIENT.crt exists already; remove it first to make a new one" >&2
  exit 1
fi
leaf "$CLIENT" clientAuth ""

echo "Written to $(pwd):"
echo "  sensor:   feed.crt feed.key clients-ca.crt"
echo "  consumer: clients-ca.crt $CLIENT.crt $CLIENT.key"
echo "  keep offline: ca.key"
