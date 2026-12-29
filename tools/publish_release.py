#!/usr/bin/env python3
"""Publish a signed version manifest and installer asset to GitHub Releases.

Requires: gh CLI authenticated with repo scope, openssl in PATH,
UPDATE_SIGNING_PASSPHRASE environment variable.
Asset upload happens before manifest publication; existing assets are never overwritten.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone


def run(cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def gh_api_get(repo, path):
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/contents/{path}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stdout or "") + (proc.stderr or "")
        if "404" in detail or "Not Found" in detail:
            return None
        sys.exit("GitHub API error while reading %s: %s" % (path, detail.strip()))
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def gh_api_put(repo, path, content_bytes, message, sha=None):
    payload = {
        "message": message,
        "content": base64.b64encode(content_bytes).decode("ascii"),
    }
    if sha:
        payload["sha"] = sha
    body = json.dumps(payload)
    return run(
        ["gh", "api", "-X", "PUT", f"repos/{repo}/contents/{path}", "--input", "-"],
        input=body,
    )


def public_key_fingerprint(signing_key, passphrase):
    env = os.environ.copy()
    env["UPDATE_SIGNING_PASSPHRASE"] = passphrase
    der = subprocess.check_output(
        ["openssl", "rsa", "-in", signing_key, "-passin",
         "env:UPDATE_SIGNING_PASSPHRASE", "-pubout", "-outform", "DER"],
        env=env,
    )
    return hashlib.sha256(der).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--app-id", required=True)
    p.add_argument("--app-name", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--installer", required=True)
    p.add_argument("--installer-type", default="inno", choices=["inno", "nsis", "zip"])
    p.add_argument("--min-version", default="")
    p.add_argument("--mandatory", action="store_true")
    p.add_argument("--silent-args", default="")
    p.add_argument("--release-notes", default="")
    p.add_argument("--signing-key", required=True, help="Encrypted private.pem (never commit)")
    p.add_argument("--repo", default="doit111/desktop-app-releases")
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()

    passphrase = os.environ.get("UPDATE_SIGNING_PASSPHRASE")
    if not passphrase:
        sys.exit("UPDATE_SIGNING_PASSPHRASE environment variable is required")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", a.app_id):
        sys.exit("app-id must match [a-z0-9][a-z0-9_-]*")
    if not re.fullmatch(r"\d+(?:\.\d+){2,3}", a.version):
        sys.exit("version must be numeric 3- or 4-part, e.g. 1.2.0 (prerelease tags are not supported by client Compare-Version)")
    if not os.path.isfile(a.installer):
        sys.exit("Installer not found: " + a.installer)
    if not os.path.isfile(a.signing_key):
        sys.exit("Signing key not found: " + a.signing_key)

    asset_name = os.path.basename(a.installer)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", asset_name):
        sys.exit("installer filename must match [A-Za-z0-9._-]+")
    tag = a.app_id + "-v" + a.version
    digest = sha256_file(a.installer)
    size = os.path.getsize(a.installer)
    download_url = "https://github.com/%s/releases/download/%s/%s" % (
        a.repo, tag, asset_name
    )
    silent = a.silent_args or (
        "/VERYSILENT /NORESTART /FORCECLOSEAPPLICATIONS /CLOSEAPPLICATIONS"
        if a.installer_type == "inno"
        else "/S" if a.installer_type == "nsis" else ""
    )
    seq = int(time.time() * 1_000_000)
    mrel = "apps/%s/latest.json" % a.app_id
    current = gh_api_get(a.repo, mrel)
    if current:
        try:
            old = json.loads(base64.b64decode(current["content"]).decode("utf-8"))
            old_seq = int(old.get("seq", 0))
        except (ValueError, KeyError, TypeError):
            old_seq = 0
        if old_seq >= seq:
            seq = old_seq + 1
    manifest = {
        "appId": a.app_id,
        "appName": a.app_name,
        "version": a.version,
        "minVersion": a.min_version or a.version,
        "mandatory": a.mandatory,
        "published": True,
        "installerType": a.installer_type,
        "assetName": asset_name,
        "downloadUrl": download_url,
        "sha256": digest,
        "sizeBytes": size,
        "silentArgs": silent,
        "releaseNotes": a.release_notes,
        "seq": seq,
        "signatureAlgorithm": "RSA-SHA256-PKCS1v15",
        "publicKeyFingerprintSha256": public_key_fingerprint(a.signing_key, passphrase),
        "publishedAt": datetime.now(timezone.utc).isoformat(),
    }
    raw = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    env = os.environ.copy()
    env["UPDATE_SIGNING_PASSPHRASE"] = passphrase
    with tempfile.TemporaryDirectory() as td:
        mpath = os.path.join(td, "latest.json")
        spath = mpath + ".sig"
        with open(mpath, "wb") as f:
            f.write(raw)
        subprocess.check_call(
            ["openssl", "dgst", "-sha256", "-sign", a.signing_key,
             "-passin", "env:UPDATE_SIGNING_PASSPHRASE", "-out", spath, mpath],
            env=env,
        )
        with open(spath, "rb") as f:
            sig = f.read()

        if a.dry_run:
            print("DRY RUN tag:", tag)
            print("SHA-256   :", digest)
            print("URL       :", download_url)
            print(json.dumps(manifest, ensure_ascii=False, indent=2))
            return

        rel_proc = subprocess.run(
            ["gh", "api", f"repos/{a.repo}/releases/tags/{tag}"],
            capture_output=True, text=True,
        )
        if rel_proc.returncode == 0:
            rel = json.loads(rel_proc.stdout)
            assets = rel.get("assets", [])
            existing = [x for x in assets if x.get("name") == asset_name]
            if existing:
                remote_path = os.path.join(td, "remote-asset")
                run(["gh", "release", "download", tag, "-p", asset_name,
                     "-O", remote_path, "--repo", a.repo])
                if sha256_file(remote_path) != digest:
                    sys.exit("Existing release asset hash differs; refusing to overwrite")
                print("Release asset already present with matching hash; reusing.")
            else:
                run(["gh", "release", "upload", tag, a.installer,
                     "--repo", a.repo])
        else:
            detail = (rel_proc.stdout or "") + (rel_proc.stderr or "")
            if "404" not in detail and "Not Found" not in detail:
                sys.exit("GitHub API error while checking release %s: %s" % (tag, detail.strip()))
            run([
                "gh", "release", "create", tag, a.installer,
                "--repo", a.repo,
                "--title", "%s v%s" % (a.app_name, a.version),
                "--notes", a.release_notes or ("Release " + tag),
            ])

        gh_api_put(
            a.repo, mrel, raw,
            "chore(%s): publish v%s" % (a.app_id, a.version),
            (gh_api_get(a.repo, mrel) or {}).get("sha"),
        )
        gh_api_put(
            a.repo, mrel + ".sig", sig,
            "chore(%s): sign v%s" % (a.app_id, a.version),
            (gh_api_get(a.repo, mrel + ".sig") or {}).get("sha"),
        )

        cat = gh_api_get(a.repo, "catalog.json")
        if not cat:
            sys.exit("catalog.json missing in repository")
        cat_obj = json.loads(base64.b64decode(cat["content"]).decode("utf-8"))
        if not any(x.get("appId") == a.app_id for x in cat_obj.get("apps", [])):
            cat_obj.setdefault("apps", []).append(
                {"appId": a.app_id, "name": a.app_name, "manifest": mrel}
            )
        cat_bytes = (json.dumps(cat_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        gh_api_put(a.repo, "catalog.json", cat_bytes, "chore: register " + a.app_id, cat["sha"])

        run([
            "gh", "workflow", "run", "publish-gate.yml",
            "--repo", a.repo, "--ref", "main",
            "-f", "app_id=" + a.app_id,
            "-f", "version=" + a.version,
            "-f", "tag=" + tag,
        ])

    print("Published %s (%s bytes, sha256=%s)" % (tag, size, digest))
    print("Workflow publish-gate triggered to verify manifest signature and asset digest.")


if __name__ == "__main__":
    main()
