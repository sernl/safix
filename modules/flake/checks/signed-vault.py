"""Build a disposable signed vault from the resolver's actual stored names."""

import hashlib
import json
import os
from pathlib import Path
from shutil import copytree
from subprocess import DEVNULL, check_output, run
import sys


out = Path(os.environ["out"])
out.mkdir()
placements = json.loads(Path(sys.argv[1]).read_text())
repository = os.urandom(32).hex()


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def sign(destination: Path, namespace: str, signer: str, **fields: object) -> None:
    record = dict(version=1, repository=repository, **fields, signer=signer)
    body = (json.dumps(record, separators=(",", ":")) + "\n").encode()
    signature = check_output(
        ["ssh-keygen", "-q", "-Y", "sign", "-f", signer, "-n", namespace], input=body
    )
    write(destination, body + signature)


def digest(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def statement(vault: Path, placement: dict, signer: str, parent: Path | None = None) -> None:
    file = placement["file"]
    paths = {p[field] for entries in placements.values() for p in entries.values()
             if p["file"] == file for field in ("file", "public", "definitionRecord",
                                               "stampRecord", "audienceRecord") if p[field]}
    sign(vault / placement["statement"], "safix-statement@safix", signer,
         path=file, serial=2 if parent else 1, parents=[digest(parent)] if parent else [],
         files={name: digest(vault / name) for name in sorted(paths)},
         entries=sorted({p["definitionRecord"] for entries in placements.values()
                         for p in entries.values() if p["file"] == file}))


for name in ["alice", "limited", "outsider"]:
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", name], check=True)
    write(out / f"{name}.pub", Path(f"{name}.pub").read_bytes().strip())
run(["age-keygen", "-pq=false", "-o", out / "identity"], stderr=DEVNULL, check=True)
recipient = check_output(["age-keygen", "-y", out / "identity"]).strip()
write(out / "recipient", recipient)
signers = {name: {"key": (out / f"{name}.pub").read_text()} for name in ["alice", "limited"]}
signers["limited"]["directories"] = ["another-directory"]
sign(out / "declarations/.safix/roster", "safix-roster@safix", "alice", serial=1,
     parents=[], signers=signers, recipients={name: [recipient.decode()] for name in ["alice", "bob"]})

first = out / "first"
token = placements["alice"]["token"]
certificate = placements["alice"]["certificate"]
public = placements["bob"]["peer"]
write(first / public["public"], os.urandom(32).hex().encode())
statement(first, public, "alice")
write(Path(".sops.yaml"), b"creation_rules:\n  - age: " + recipient + b"\n")
run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=fixture",
     "-keyout", "tls.key", "-out", "certificate.pem"], check=True, stderr=DEVNULL)
run(["openssl", "x509", "-in", "certificate.pem", "-outform", "DER",
     "-out", out / "certificate.der"], check=True)
write(first / certificate["file"], check_output(
    ["sops", "encrypt", "--input-type", "binary", "--output-type", "binary", "certificate.pem"]
))
statement(first, certificate, "alice")
for version in ["first", "second"]:
    vault = out / version
    if version != "first":
        copytree(first, vault)
    value = os.urandom(32)
    write(out / f"{version}.expected", value)
    write(vault / token["file"], check_output(["age", "-R", out / "recipient"], input=value))
    statement(vault, token, "alice", None if version == "first" else first / token["statement"])

for case in ["replaced", "binary", "missing", "swapped", "outsider", "limited", "public", "record"]:
    vault = out / case
    copytree(first, vault)
    target = vault / token["statement"]
    if case == "replaced":
        write(vault / token["file"], (out / "second" / token["file"]).read_bytes())
    elif case == "binary":
        write(vault / certificate["file"], check_output(
            ["sops", "encrypt", "--input-type", "binary", "--output-type", "binary", "certificate.pem"]
        ))
    elif case == "missing":
        target.unlink()
    elif case == "swapped":
        write(target, (first / public["statement"]).read_bytes())
    elif case == "public":
        write(vault / public["public"], os.urandom(32).hex().encode())
    elif case == "record":
        write(vault / token["audienceRecord"], os.urandom(32))
    else:
        statement(vault, token, case)
        if case == "outsider":
            sign(vault / ".safix/roster", "safix-roster@safix", case, serial=1, parents=[],
                 signers={case: {"key": (out / "outsider.pub").read_text()}}, recipients={})
