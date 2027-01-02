"""Registers one account on a Vaultwarden server the way a Bitwarden client
does, because `bw` has no register command.

Keys are made as the clients make them for the PBKDF2 key derivation: the
master key is PBKDF2-SHA256 over the password salted with the lowercased
email, the server sees only one further PBKDF2 round of it keyed by the
password, and the account's symmetric key is wrapped as a type-2 EncString
under the master key stretched by HKDF into an encryption and a MAC key.
The routes are Vaultwarden's `/identity/accounts/register/send-verification-email`,
which returns the verification token directly when mail is disabled, and
`/identity/accounts/register/finish`.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

ITERATIONS = 600000


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def expand(key: bytes, info: bytes) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(key)


def enc_string(plaintext: bytes, enc_key: bytes, mac_key: bytes) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    mac = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    return f"2.{b64(iv)}|{b64(ciphertext)}|{b64(mac)}"


def post(url: str, body: dict, accept: str) -> bytes:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Accept": accept},
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return response.read()


def organization(
    server: str, email: str, password_hash: str, public: rsa.RSAPublicKey
) -> None:
    form = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "scope": "api offline_access",
            "client_id": "cli",
            "username": email,
            "password": password_hash,
            "deviceType": 8,
            "deviceIdentifier": "b18a6e9c-d946-4079-a20f-cb12a4c0c9bf",
            "deviceName": "fixture",
        }
    )
    with urllib.request.urlopen(
        f"{server}/identity/connect/token", form.encode()
    ) as response:
        token = json.load(response)["access_token"]
    organization_key = os.urandom(64)
    wrapped = public.encrypt(
        organization_key,
        asymmetric_padding.OAEP(
            mgf=asymmetric_padding.MGF1(hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None,
        ),
    )
    request = urllib.request.Request(
        f"{server}/api/organizations",
        data=json.dumps(
            {
                "billingEmail": email,
                "collectionName": enc_string(
                    b"Team", organization_key[:32], organization_key[32:]
                ),
                "name": "Fixture",
                "planType": 0,
                "key": "4." + b64(wrapped),
            }
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    with urllib.request.urlopen(request) as response:
        response.read()


def main() -> None:
    server, email, password_file = sys.argv[1:4]
    with open(password_file, "rb") as handle:
        password = handle.read().rstrip(b"\n")
    master = hashlib.pbkdf2_hmac(
        "sha256", password, email.lower().encode(), ITERATIONS, 32
    )
    master_hash = hashlib.pbkdf2_hmac("sha256", master, password, 1, 32)
    symmetric = os.urandom(64)
    protected = enc_string(symmetric, expand(master, b"enc"), expand(master, b"mac"))
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_der = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    token = json.loads(
        post(
            f"{server}/identity/accounts/register/send-verification-email",
            {"email": email, "name": "alice"},
            "application/json",
        )
    )
    post(
        f"{server}/identity/accounts/register/finish",
        {
            "email": email,
            "emailVerificationToken": token,
            "kdf": 0,
            "kdfIterations": ITERATIONS,
            "masterPasswordHash": b64(master_hash),
            "key": protected,
            "keys": {
                "publicKey": b64(public_der),
                "encryptedPrivateKey": enc_string(
                    private_der, symmetric[:32], symmetric[32:]
                ),
            },
        },
        "application/json",
    )
    organization(server, email, b64(master_hash), private.public_key())


main()
