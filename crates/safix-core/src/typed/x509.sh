# The x509_identity fragment: a self-signed P-256 certificate and its key.
#
# Runs inside the envelope with OpenSSL 3, mkdir and cp, under
# bash -euo pipefail, with the staging root as its working directory. Its
# options arrive as variables, none of which is a value:
#   SAFIX_X509_SAN     subjectAltName, as DNS:<name> and IP:<address> joined by ","
#   SAFIX_X509_CN      the subject's common name
#   SAFIX_X509_USAGES  extendedKeyUsage, serverAuth and clientAuth joined by ","
#   SAFIX_X509_DAYS    the lifetime in days
# It writes three files under $out, one per role, and the runtime maps them
# onto the declared outputs:
#   identity     base64 of an empty-password PKCS#12, with no trailing newline
#   certificate  the certificate, PEM
#   private_key  the key, PKCS#8 PEM
# The key and the certificate are checked against each other, and the archive
# against the empty password, before anything is written to $out; a
# disagreement exits 65, which the runtime reports as a typed mismatch.

umask 077
work="$PWD/x509"
mkdir "$work"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/key.pem"

extensions=(
  -addext "subjectAltName=$SAFIX_X509_SAN"
  -addext "basicConstraints=critical,CA:FALSE"
  -addext "keyUsage=critical,digitalSignature"
)
if [ -n "$SAFIX_X509_USAGES" ]; then
  extensions+=(-addext "extendedKeyUsage=$SAFIX_X509_USAGES")
fi

openssl req -new -x509 -sha256 \
  -key "$work/key.pem" \
  -subj "/CN=$SAFIX_X509_CN" \
  -days "$SAFIX_X509_DAYS" \
  "${extensions[@]}" \
  -out "$work/certificate.pem"

certificate_public=$(openssl x509 -in "$work/certificate.pem" -noout -pubkey)
key_public=$(openssl pkey -in "$work/key.pem" -pubout)
if [ "$certificate_public" != "$key_public" ]; then
  echo "x509_identity: the certificate does not carry the key's public half" >&2
  exit 65
fi

openssl pkcs12 -export -passout pass: \
  -inkey "$work/key.pem" -in "$work/certificate.pem" \
  -out "$work/identity.p12"

if ! openssl pkcs12 -info -noout -passin pass: -in "$work/identity.p12" >/dev/null 2>&1; then
  echo "x509_identity: the archive does not open with the empty password" >&2
  exit 65
fi

openssl base64 -A -in "$work/identity.p12" >"$out/identity"
cp "$work/certificate.pem" "$out/certificate"
openssl pkey -in "$work/key.pem" -out "$out/private_key"
