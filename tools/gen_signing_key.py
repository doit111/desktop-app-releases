#!/usr/bin/env python3
"""Generate a passphrase-protected RSA-2048 key pair for signing update manifests.

Private key is AES-256 encrypted and written outside the repository by default.
Public keys and the public-key fingerprint are written into keys/ for commit and
client pinning.
"""
import argparse
import base64
import hashlib
import os
import re
import secrets
import subprocess


def run(cmd, env=None):
    return subprocess.check_output(
        cmd, text=True, stderr=subprocess.STDOUT, env=env
    )


def pem_to_xml(pub_pem_path):
    text = run(["openssl", "rsa", "-pubin", "-in", pub_pem_path, "-text", "-noout"])
    m = re.search(r"(?i)modulus:\s*\n((?:\s+[0-9a-fA-F:]+\n)+)", text)
    if not m:
        raise RuntimeError("Cannot parse RSA modulus from public key")
    hexstr = "".join(re.findall(r"[0-9a-fA-F]+", m.group(1)))
    if hexstr.startswith("00"):
        hexstr = hexstr[2:]
    modulus = base64.b64encode(bytes.fromhex(hexstr)).decode("ascii")
    e = re.search(r"Exponent:\s*(\d+)", text)
    if not e:
        raise RuntimeError("Cannot parse RSA exponent from public key")
    exp_int = int(e.group(1))
    exponent = base64.b64encode(
        exp_int.to_bytes((exp_int.bit_length() + 7) // 8, "big")
    ).decode("ascii")
    return "<RSAKeyValue><Modulus>%s</Modulus><Exponent>%s</Exponent></RSAKeyValue>" % (
        modulus,
        exponent,
    )


def public_key_fingerprint(pub_pem_path):
    der = subprocess.check_output(
        ["openssl", "rsa", "-pubin", "-in", pub_pem_path, "-outform", "DER"]
    )
    digest = hashlib.sha256(der).digest()
    return digest.hex(), base64.b64encode(digest).decode("ascii")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--private-out", default="local-keys/private.pem")
    p.add_argument("--public-pem", default="keys/public.pem")
    p.add_argument("--public-xml", default="keys/public.xml")
    p.add_argument("--passphrase-file", default="local-keys/passphrase.txt")
    a = p.parse_args()

    for target in (a.private_out, a.public_pem, a.public_xml, a.passphrase_file):
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)

    passphrase = os.environ.get("UPDATE_SIGNING_PASSPHRASE")
    generated = False
    if not passphrase:
        passphrase = secrets.token_urlsafe(32)
        generated = True
        with open(a.passphrase_file, "w", encoding="utf-8") as f:
            f.write(passphrase + "\n")
        os.chmod(a.passphrase_file, 0o600)

    env = os.environ.copy()
    env["UPDATE_SIGNING_PASSPHRASE"] = passphrase
    run(
        ["openssl", "genrsa", "-aes256", "-passout", "env:UPDATE_SIGNING_PASSPHRASE",
         "-out", a.private_out, "2048"],
        env=env,
    )
    os.chmod(a.private_out, 0o600)
    run(["openssl", "rsa", "-in", a.private_out, "-passin",
         "env:UPDATE_SIGNING_PASSPHRASE", "-pubout", "-out", a.public_pem], env=env)
    xml = pem_to_xml(a.public_pem)
    with open(a.public_xml, "w", encoding="utf-8") as f:
        f.write(xml + "\n")
    hex_fp, b64_fp = public_key_fingerprint(a.public_pem)

    print("Private key :", a.private_out, "(AES-256 encrypted, NEVER commit)")
    if generated:
        print("Passphrase  :", a.passphrase_file,
              "(generated; move to a password manager and delete this file)")
    print("Public PEM  :", a.public_pem, "(commit)")
    print("Public XML  :", a.public_xml, "(commit; embed in desktop client)")
    print("Public key SHA-256 (hex):", hex_fp)
    print("Public key SHA-256 (b64):", b64_fp)
    print("Pin the fingerprint above in the client to prevent public-key substitution.")


if __name__ == "__main__":
    main()
