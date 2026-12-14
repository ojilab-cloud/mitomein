#!/bin/sh
# Offline synthetic TEST ONLY keys. Public fixtures, never production credentials.
# Regeneration requires OpenSSL 3; dates are explicit to avoid a build-time clock dependency.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d ./generate.XXXXXX)
trap 'rm -rf "$work"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca-key.pem" -out ca.pem -days 36525 -subj '/CN=Mitomein TEST ONLY CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/unrelated-key.pem" -out unrelated-ca.pem -days 36525 -subj '/CN=Mitomein UNRELATED TEST ONLY CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:2048 -nodes -keyout server-key.pem -out "$work/server.csr" -subj '/CN=localhost TEST ONLY'
touch "$work/index"
printf '01\n' > "$work/serial"
printf '%s\n' '[ca]' 'default_ca=issuer' '[issuer]' "database=$work/index" "serial=$work/serial" "new_certs_dir=$work" 'certificate=ca.pem' "private_key=$work/ca-key.pem" 'default_md=sha256' 'policy=policy' 'unique_subject=no' 'x509_extensions=server' '[policy]' 'commonName=supplied' '[server]' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:localhost,IP:127.0.0.1' > "$work/ca.cnf"
openssl ca -batch -notext -config "$work/ca.cnf" -in "$work/server.csr" -out server.pem -startdate 20200101000000Z -enddate 21260101000000Z
openssl ca -batch -notext -config "$work/ca.cnf" -in "$work/server.csr" -out expired-server.pem -startdate 20200101000000Z -enddate 20210101000000Z
