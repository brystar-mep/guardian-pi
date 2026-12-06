#!/usr/bin/env python3
"""Signs and publishes BryStar Guardian Pi releases: the repository brystar-mep/guardian-pi.

  publish.py publish --run-id ID   a successful run of brystar-mep/Guardian on main: its pi-release artifact
                                   becomes a release on the beta channel (and, for a security rebuild of the
                                   stable code, on the stable channel too, rolling out over 72 hours)
  publish.py refresh               sign the channel files again with a new expiry (weekly, from Guardian)
  publish.py promote --tag TAG     put a published release on the stable channel (control.yml, Ridvik)
  publish.py pause | resume        stop or restart installs from both channels (control.yml, Ridvik)
  publish.py blocklist --run-id ID a successful run of Guardian's blocklist.yml on main: its bundle becomes the
                                   one in channels/blocklist.json, or, if its lists are unchanged, the published
                                   one is signed again with a new expiry (weekly, and when the lists change)

Environment: PI_RELEASE_KEY, the release key's Ed25519 private half in PEM, or for the blocklist action
PI_BLOCKLIST_KEY, the blocklist key's (secrets of this repository's environment, which only main may use);
GUARDIAN_READ_TOKEN, which may only read brystar-mep/Guardian's runs and artifacts; GH_TOKEN, this workflow's
token (releases); GITHUB_REPOSITORY and GITHUB_API_URL, which Actions sets. Python 3.11+, stdlib only, and the
openssl command (OpenSSL 3).

A channel file is {"format": 1, "manifest": base64, "signature": base64}: Ed25519 over
"guardian-sign-v1" 0x00 len("pi-release") "pi-release" manifest, the signed-message format of guardian-seal
(Guardian's shared/crypto/README.md), which the Pi uses to check it; the blocklist's channel file is the same
with "pi-blocklist" and the blocklist key, so neither key can stand in for the other. This job signs only what it
has hashed itself, from a run it has checked: main, finished, successful, of ci.yml, pi-security.yml or
blocklist.yml, at a commit main contains. Anything it signs again (refresh, promote, pause, an unchanged
blocklist) must carry its own signature first.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import struct
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

SOURCE = "brystar-mep/Guardian"
WORKFLOWS = {".github/workflows/ci.yml": "feature", ".github/workflows/pi-security.yml": "security",
             ".github/workflows/blocklist.yml": "blocklist"}
EVENTS = ("push", "schedule", "workflow_dispatch")
ARTIFACT = "pi-release"
CONTEXT = b"pi-release"
CHANNELS_TAG = "channels"
EXPIRES = timedelta(days=30)
STABLE_HOURS = 72
WAIT = 45 * 60
ASSETS = ("boot.vfat.gz", "system.erofs", "sbom.spdx.json", "packages.txt")
# The release key's public half, as built into every Pi image (Guardian's appliance/image update.json, beside
# the recovery key 6iZWFjb2Mk/5f3xRiMlOEHmfNWYY9QHmLFhwow4Jilk=, whose private half never comes online).
# PI_RELEASE_KEY must be its private half; anything else, the recovery key above all, is refused.
RELEASE_KEY = "ds+BoVeGfU5lazJWRjoz9CKah+PJmWk0wYP8OBRfsdQ="
# The blocklist key's public half, as built into every Pi image (Guardian's appliance/image blocklist.json). It
# signs only blocklist.json; PI_BLOCKLIST_KEY must be its private half.
BLOCKLIST_KEY = "GHDsPOpNryMH2rZP3AAzENvaI8KoCmVDY3ZZeKTwA6Q="
BLOCKLIST_CONTEXT = b"pi-blocklist"
BLOCKLIST_ARTIFACT = "blocklist"
BLOCKLIST_TAG = "blocklist"
BLOCKLIST_KEEP = 4               # bundles kept in the blocklist release; Pis only ever fetch the newest
BLOCKLIST_MAX = 20_000_000       # bytes: the Pi's budget (decided 5 Dec 2026)
_BUNDLE_FILE = re.compile(r"^blocklist-([0-9]{10})\.bin$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,120}$")
_VERSION = re.compile(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
SOURCE_OFFER = """Source code: these images contain programs under the GNU GPL and other licences (the full list is in
sbom.spdx.json). For three years after we distribute a release, BRYSTAR MEP India Pvt. Ltd. will give anyone
who asks the complete corresponding source code of those programs, at no more than our cost of physically
providing it. Write to info@brystar.in and name the release tag."""


class PublishError(Exception):
    pass


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def rfc(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- signing (openssl, Ed25519) -------------------------------------------------------------------

class Signer:
    """One key, for one context: the release key for "pi-release", the blocklist key for "pi-blocklist"."""

    def __init__(self, pem: str, work: Path, expected: str | None = None, context: bytes = CONTEXT,
                 name: str = "PI_RELEASE_KEY"):
        if "PRIVATE KEY" not in pem:
            raise PublishError(f"{name} is not a PEM private key")
        self.work, self.context, self.name = work, context, name
        stem = name.lower()
        self.key = work / f"{stem}.pem"
        fd = os.open(self.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(pem.strip() + "\n")
        der = self._openssl("pkey", "-in", str(self.key), "-pubout", "-outform", "DER")
        if len(der) != 44:
            raise PublishError(f"{name} is not an Ed25519 key")
        self.public = base64.b64encode(der[-32:]).decode()
        if expected is not None and self.public != expected:
            what = name.removeprefix("PI_").removesuffix("_KEY").lower()
            raise PublishError(f"{name}'s public half is {self.public}, not the {what} key {expected}")
        self.public_pem = work / f"{stem}.pub.pem"
        self.public_pem.write_bytes(self._openssl("pkey", "-in", str(self.key), "-pubout"))
        self.message, self.signature = work / f"{stem}.message.bin", work / f"{stem}.signature.bin"

    def _openssl(self, *args: str, data: bytes | None = None) -> bytes:
        done = subprocess.run(["openssl", *args], input=data, capture_output=True, check=False)
        if done.returncode != 0:
            raise PublishError(f"openssl {args[0]} failed: {done.stderr.decode(errors='replace').strip()[-300:]}")
        return done.stdout

    def framed(self, message: bytes) -> bytes:
        return b"guardian-sign-v1\x00" + bytes([len(self.context)]) + self.context + message

    def sign(self, message: bytes) -> str:
        source = self.message
        source.write_bytes(self.framed(message))
        signature = self._openssl("pkeyutl", "-sign", "-inkey", str(self.key), "-rawin", "-in", str(source))
        if len(signature) != 64:
            raise PublishError("openssl did not make a 64-byte Ed25519 signature")
        return base64.b64encode(signature).decode()

    def verify(self, message: bytes, signature: str) -> bool:
        source, sig = self.message, self.signature
        source.write_bytes(self.framed(message))
        try:
            sig.write_bytes(base64.b64decode(signature, validate=True))
        except ValueError:
            return False
        done = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(self.public_pem), "-rawin",
                               "-in", str(source), "-sigfile", str(sig)], capture_output=True, check=False)
        return done.returncode == 0

    def channel_file(self, manifest: dict) -> bytes:
        signed = json.dumps(manifest, indent=1, sort_keys=True).encode()
        return json.dumps({"format": 1, "manifest": base64.b64encode(signed).decode(),
                           "signature": self.sign(signed)}).encode()

    def open(self, data: bytes, what: str) -> dict:
        """A channel file this job signed before; anything else is refused, never signed again."""
        try:
            outer = json.loads(data)
            signed = base64.b64decode(outer["manifest"], validate=True)
            if self.verify(signed, outer["signature"]):
                return json.loads(signed)
        except (ValueError, KeyError, TypeError):
            pass
        raise PublishError(f"{what} does not carry this key's signature; refusing to sign it again")


# ---- GitHub -------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, token: str, api: str):
        self.token, self.api = token, api.rstrip("/")

    def request(self, method: str, url: str, body: bytes | None = None, kind: str = "application/json",
                accept: str = "application/vnd.github+json", follow: bool = True) -> tuple[int, dict, bytes]:
        if not url.startswith("http"):
            url = self.api + url
        headers = {"Authorization": f"Bearer {self.token}", "Accept": accept,
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "guardian-pi-publish"}
        if body is not None:
            headers["Content-Type"] = kind
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(urllib.request.Request(url, data=body, method=method, headers=headers),
                             timeout=300) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as error:
            if error.code in (301, 302, 303, 307, 308) and follow:
                # a pre-signed download address: fetch it without our token
                with urllib.request.urlopen(urllib.request.Request(
                        error.headers["Location"], headers={"User-Agent": "guardian-pi-publish"}),
                        timeout=300) as response:
                    return response.status, dict(response.headers), response.read()
            detail = error.read().decode(errors="replace")[:300]
            raise PublishError(f"{method} {urllib.parse.urlsplit(url).path}: HTTP {error.code} {detail}") from error

    def json(self, method: str, url: str, value: dict | None = None):
        body = json.dumps(value).encode() if value is not None else None
        status, _, data = self.request(method, url, body)
        return json.loads(data) if data else None


class Repository:
    """This repository's releases and their assets."""

    def __init__(self, github: GitHub, name: str):
        self.github, self.name = github, name

    def releases(self) -> list[dict]:
        found, page = [], 1
        while True:
            batch = self.github.json("GET", f"/repos/{self.name}/releases?per_page=100&page={page}")
            found += batch
            if len(batch) < 100:
                return found
            page += 1

    def by_tag(self, tag: str) -> dict | None:
        return next((r for r in self.releases() if r["tag_name"] == tag), None)

    def create(self, tag: str, title: str, body: str, prerelease: bool) -> dict:
        return self.github.json("POST", f"/repos/{self.name}/releases", {
            "tag_name": tag, "name": title, "body": body, "prerelease": prerelease, "make_latest": "false"})

    def asset(self, release: dict, name: str) -> dict | None:
        return next((a for a in release.get("assets", []) if a["name"] == name), None)

    def download(self, asset: dict) -> bytes:
        return self.github.request("GET", asset["url"], accept="application/octet-stream")[2]

    def upload(self, release: dict, name: str, data: bytes) -> dict:
        target = release["upload_url"].split("{", 1)[0] + "?" + urllib.parse.urlencode({"name": name})
        return json.loads(self.github.request("POST", target, data, "application/octet-stream")[2])

    def replace(self, release: dict, name: str, data: bytes) -> None:
        """Upload under a temporary name, then swap, so the address never serves half a file."""
        release = self.github.json("GET", release["url"])
        stale = self.asset(release, f"{name}.new")
        if stale:
            self.github.request("DELETE", stale["url"])
        fresh = self.upload(release, f"{name}.new", data)
        old = self.asset(release, name)
        if old:
            self.github.request("DELETE", old["url"])
        self.github.json("PATCH", fresh["url"], {"name": name})

    def channels(self) -> dict:
        release = self.by_tag(CHANNELS_TAG)
        if release is None:
            release = self.create(CHANNELS_TAG, "Update channels",
                                  "The signed files Guardian Pis read to find their updates: stable.json and "
                                  "beta.json, and blocklist.json for their category lists. Not a release itself.",
                                  prerelease=True)
        return release


# ---- the artifact from Guardian -----------------------------------------------------------------

def checked_run(source: GitHub, run_id: str, wait: float = WAIT, poll: float = 30) -> tuple[dict, str]:
    if not run_id.isdigit():
        raise PublishError("--run-id is a number")
    deadline = time.monotonic() + wait
    while True:
        run = source.json("GET", f"/repos/{SOURCE}/actions/runs/{run_id}")
        if run.get("status") == "completed" or time.monotonic() > deadline:
            break
        time.sleep(poll)
    kind = WORKFLOWS.get(run.get("path", ""))
    problems = [
        (run.get("repository", {}).get("full_name") != SOURCE, f"not a run of {SOURCE}"),
        (run.get("status") != "completed", "the run has not finished"),
        (run.get("conclusion") != "success", f"the run did not succeed ({run.get('conclusion')})"),
        (run.get("head_branch") != "main", f"a run of {run.get('head_branch')}, not main"),
        (run.get("event") not in EVENTS, f"a {run.get('event')} run"),
        (kind is None, f"a run of {run.get('path')}"),
        (not _SHA.match(str(run.get("head_sha", ""))), "no commit"),
    ]
    for bad, why in problems:
        if bad:
            raise PublishError(why)
    compare = source.json("GET", f"/repos/{SOURCE}/compare/{run['head_sha']}...main")
    if compare.get("status") not in ("identical", "ahead"):
        raise PublishError("main does not contain the run's commit")
    return run, kind


def fetch_artifact(source: GitHub, run: dict, work: Path, name: str = ARTIFACT) -> Path:
    listing = source.json("GET", f"/repos/{SOURCE}/actions/runs/{run['id']}/artifacts")
    artifact = next((a for a in listing.get("artifacts", []) if a["name"] == name and not a.get("expired")),
                    None)
    if artifact is None:
        raise PublishError(f"the run has no {name} artifact")
    data = source.request("GET", artifact["archive_download_url"])[2]
    target = work / "artifact"
    target.mkdir()
    archive = work / "artifact.zip"
    archive.write_bytes(data)
    with zipfile.ZipFile(archive) as zipped:
        for info in zipped.infolist():
            if info.is_dir() or not _NAME.match(info.filename):
                raise PublishError(f"unexpected file in the artifact: {info.filename!r}")
            (target / info.filename).write_bytes(zipped.read(info))
    return target


def sha256_file(path: Path, gzipped: bool = False) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with (gzip.open(path, "rb") if gzipped else open(path, "rb")) as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def checked_meta(folder: Path, run: dict, kind: str) -> dict:
    try:
        meta = json.loads((folder / "meta.json").read_text())
    except (OSError, ValueError) as error:
        raise PublishError(f"meta.json: {error}") from error
    expect = [
        (meta.get("format") == 1, "format 1"),
        (bool(_VERSION.match(str(meta.get("version", "")))), "a version like 0.1.0"),
        (isinstance(meta.get("build"), int) and 1_600_000_000 <= meta["build"] <= 9_999_999_999, "a build number"),
        (bool(_SHA.match(str(meta.get("commit", "")))), "a commit"),
        # new code is built at the run's own commit; a security rebuild at the stable commit (checked later)
        (kind == "security" or meta.get("commit") == run["head_sha"], "the run's commit"),
        (meta.get("device") == "rpi5" and meta.get("flavour") == "production", "a production image for rpi5"),
        (meta.get("kind") == kind, f"kind {kind} for this workflow"),
        (meta.get("test") is not True, "a release build (it is a test build, without the Firebase API key)"),
    ]
    for ok, what in expect:
        if not ok:
            raise PublishError(f"meta.json: not {what}")
    for name, encoding in (("boot", "gzip"), ("system", "raw")):
        payload = meta["payloads"][name]
        path = folder / payload["file"]
        if payload.get("encoding") != encoding or not path.is_file():
            raise PublishError(f"meta.json: payload {name} is not a {encoding} file in the artifact")
        sha, size = sha256_file(path, gzipped=encoding == "gzip")
        if (sha, size, path.stat().st_size) != (payload["sha256"], payload["size"], payload["download"]):
            raise PublishError(f"payload {name}: the file does not match meta.json")
    deb = folder / meta["deb"]["file"]
    if not deb.is_file() or sha256_file(deb)[0] != meta["deb"]["sha256"]:
        raise PublishError("the package does not match meta.json")
    for name in (meta["flash"], meta["sbom"], meta["packages"]):
        if not (folder / name).is_file():
            raise PublishError(f"{name} is missing")
    return meta


# ---- the actions --------------------------------------------------------------------------------

def manifest(channel: str, release: dict, rollout_hours: int, paused: bool = False) -> dict:
    moment = now()
    return {"format": 1, "product": "guardian-pi", "channel": channel, "issued": rfc(moment),
            "expires": rfc(moment + EXPIRES), "paused": paused,
            "rollout": {"start": rfc(moment), "hours": rollout_hours}, "release": release}


def published_builds(repository: Repository) -> list[int]:
    builds = []
    for release in repository.releases():
        match = re.fullmatch(r"pi-[0-9.]+-([0-9]{10})", release["tag_name"])
        if match:
            builds.append(int(match.group(1)))
    return builds


def current(repository: Repository, signer: Signer, channel: str) -> dict | None:
    asset = repository.asset(repository.channels(), f"{channel}.json")
    return signer.open(repository.download(asset), f"{channel}.json") if asset else None


def publish(repository: Repository, source: GitHub, signer: Signer, run_id: str, work: Path,
            download_base: str, wait: float = WAIT) -> str:
    run, kind = checked_run(source, run_id, wait)
    if kind == "blocklist":
        raise PublishError("a run of the blocklist workflow: that is the blocklist action")
    folder = fetch_artifact(source, run, work)
    meta = checked_meta(folder, run, kind)
    tag = f"pi-{meta['version']}-{meta['build']}"
    if repository.by_tag(tag):
        return f"{tag} is published already"
    if any(build >= meta["build"] for build in published_builds(repository)):
        raise PublishError(f"build {meta['build']} is not newer than every published build")
    stable = current(repository, signer, "stable")
    to_stable = kind == "security" and stable is not None and stable["release"]["commit"] == meta["commit"]
    if kind == "security" and not to_stable:
        raise PublishError("a security rebuild must be of the commit on the stable channel")
    if kind == "security" and source.json("GET", f"/repos/{SOURCE}/compare/{meta['commit']}...main").get(
            "status") not in ("identical", "ahead"):
        raise PublishError("main does not contain the stable commit")
    release = {"tag": tag, "version": meta["version"], "build": meta["build"], "commit": meta["commit"],
               "flavour": "production", "device": meta["device"], "payloads": {
                   name: {"url": f"{download_base}{tag}/{p['file']}", "size": p["size"], "sha256": p["sha256"],
                          "encoding": p["encoding"], "download": p["download"]}
                   for name, p in meta["payloads"].items()}}
    built = datetime.fromtimestamp(meta["build"], timezone.utc)
    notes = (f"{'Security rebuild of the stable code' if kind == 'security' else 'New code from main'}, "
             f"built {built:%d %b %Y %H:%M} UTC from Guardian commit {meta['commit'][:12]}.\n\n"
             f"Channel: beta{' and stable (rolling out over 72 hours)' if to_stable else ''}. "
             f"Flash `{meta['flash']}` with Raspberry Pi Imager (Use custom) for a new Pi; Pis already running "
             f"Guardian update themselves.\n\n{SOURCE_OFFER}\n")
    target = repository.create(tag, f"Guardian Pi {meta['version']} (build {meta['build']})", notes,
                               prerelease=not to_stable)
    for name in (*ASSETS, meta["flash"], meta["deb"]["file"]):
        repository.upload(target, name, (folder / name).read_bytes())
    beta = signer.channel_file(manifest("beta", release, 0))
    repository.upload(target, "release.json", beta)
    channels = repository.channels()
    repository.replace(channels, "beta.json", beta)
    if to_stable:
        repository.replace(channels, "stable.json", signer.channel_file(manifest("stable", release, STABLE_HOURS)))
    return f"{tag} published to beta{' and stable' if to_stable else ''}"


def promote(repository: Repository, signer: Signer, tag: str) -> str:
    target = repository.by_tag(tag)
    asset = target and repository.asset(target, "release.json")
    if not asset:
        raise PublishError(f"{tag} is not a published release")
    release = signer.open(repository.download(asset), f"{tag}/release.json")["release"]
    stable = current(repository, signer, "stable")
    if stable and stable["release"]["build"] >= release["build"]:
        raise PublishError(f"stable already has build {stable['release']['build']}")
    repository.replace(repository.channels(), "stable.json",
                       signer.channel_file(manifest("stable", release, STABLE_HOURS)))
    repository.github.json("PATCH", target["url"], {"prerelease": False, "make_latest": "true"})
    return f"{tag} is on the stable channel, rolling out over {STABLE_HOURS} hours"


def resign(repository: Repository, signer: Signer, paused: bool | None) -> str:
    """refresh (paused None): a new expiry. pause and resume: the same, with the flag set."""
    done = []
    channels = repository.channels()
    for channel in ("beta", "stable"):
        manifest_now = current(repository, signer, channel)
        if manifest_now is None:
            continue
        moment = now()
        manifest_now.update(issued=rfc(moment), expires=rfc(moment + EXPIRES))
        if paused is not None:
            manifest_now["paused"] = paused
        repository.replace(channels, f"{channel}.json", signer.channel_file(manifest_now))
        done.append(channel)
    state = {None: "renewed", True: "paused", False: "resumed"}[paused]
    return f"{', '.join(done) or 'no channel'} {state}"


# ---- the blocklist ------------------------------------------------------------------------------

BLOCKLIST_NOTES = """The category lists Guardian Pis block by: blocklist-<version>.bin, signed through
channels/blocklist.json with the blocklist key. Built weekly from BryStar's own list and every list Guardian's
data/blocklists/MANIFEST.toml approves, each under its own licence (blocklist.json names them). Not a release
itself."""


def checked_blocklist(folder: Path, run: dict) -> tuple[dict, bytes]:
    """The compiler's report and bundle, checked against each other and against the run."""
    try:
        meta = json.loads((folder / "blocklist.json").read_text())
        data = (folder / "blocklist.bin").read_bytes()
    except (OSError, ValueError) as error:
        raise PublishError(f"the blocklist artifact: {error}") from error
    segments = meta.get("segments")
    expect = [
        (meta.get("format") == 1, "format 1"),
        (isinstance(meta.get("version"), int) and 1_600_000_000 <= meta["version"] <= 9_999_999_999,
         "a version (the build time)"),
        (meta.get("bytes") == len(data) and 19 <= len(data) <= BLOCKLIST_MAX,
         f"the file's size, at most {BLOCKLIST_MAX:,} bytes"),
        (meta.get("sha256") == hashlib.sha256(data).hexdigest(), "the file's SHA-256"),
        (meta.get("content") == hashlib.sha256(data[15:-4]).hexdigest(), "the lists' SHA-256"),
        (meta.get("commit") == run["head_sha"], "the run's commit"),
        (isinstance(meta.get("entries"), int) and meta["entries"] >= 1, "a count of names"),
        (isinstance(segments, list) and 1 <= len(segments) <= 16 and all(
            isinstance(s, dict) and all(isinstance(s.get(k), str) for k in ("id", "licence", "attribution"))
            for s in segments), "segments with an id, licence and attribution"),
    ]
    for ok, what in expect:
        if not ok:
            raise PublishError(f"blocklist.json: not {what}")
    if data[:4] != b"GCBL" or struct.unpack_from("<HQ", data, 4) != (1, meta["version"]):
        raise PublishError("blocklist.bin is not a format 1 bundle of the version blocklist.json names")
    if zlib.crc32(data[:-4]) & 0xFFFFFFFF != struct.unpack_from("<I", data, len(data) - 4)[0]:
        raise PublishError("blocklist.bin's CRC does not match")
    return meta, data


def publish_blocklist(repository: Repository, source: GitHub, signer: Signer, run_id: str, work: Path,
                      download_base: str, wait: float = WAIT) -> str:
    run, kind = checked_run(source, run_id, wait)
    if kind != "blocklist":
        raise PublishError(f"a run of {run.get('path')}, not of the blocklist workflow")
    folder = fetch_artifact(source, run, work, BLOCKLIST_ARTIFACT)
    meta, data = checked_blocklist(folder, run)
    channels = repository.channels()
    asset = repository.asset(channels, "blocklist.json")
    published = signer.open(repository.download(asset), "blocklist.json") if asset else None
    moment = now()
    if published is not None and published["bundle"]["content"] == meta["content"]:
        published.update(issued=rfc(moment), expires=rfc(moment + EXPIRES))
        repository.replace(channels, "blocklist.json", signer.channel_file(published))
        return f"blocklist {published['bundle']['version']} unchanged: signed again until {published['expires']}"
    if published is not None and published["bundle"]["version"] >= meta["version"]:
        raise PublishError(f"version {meta['version']} is not newer than the published {published['bundle']['version']}")
    release = repository.by_tag(BLOCKLIST_TAG) or repository.create(BLOCKLIST_TAG, "Blocklist bundles",
                                                                     BLOCKLIST_NOTES, prerelease=True)
    name = f"blocklist-{meta['version']}.bin"
    if repository.asset(release, name) is None:
        repository.upload(release, name, data)
    bundle = {"version": meta["version"], "url": f"{download_base}{BLOCKLIST_TAG}/{name}", "size": len(data),
              "sha256": meta["sha256"], "content": meta["content"], "entries": meta["entries"],
              "commit": meta["commit"],
              "segments": [{k: s[k] for k in ("id", "licence", "attribution")} for s in meta["segments"]]}
    repository.replace(channels, "blocklist.json", signer.channel_file({
        "format": 1, "product": "guardian-pi", "kind": "blocklist", "issued": rfc(moment),
        "expires": rfc(moment + EXPIRES), "bundle": bundle}))
    release = repository.github.json("GET", release["url"])
    bundles = sorted((int(m.group(1)), a) for a in release.get("assets", []) if (m := _BUNDLE_FILE.match(a["name"])))
    for _, old in bundles[:-BLOCKLIST_KEEP]:
        repository.github.request("DELETE", old["url"])
    return f"blocklist {meta['version']} published: {meta['entries']} names, {len(data):,} bytes"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("publish", "refresh", "promote", "pause", "resume", "blocklist"))
    parser.add_argument("--run-id", default="")
    parser.add_argument("--tag", default="")
    args = parser.parse_args(argv)
    repository_name = os.environ.get("GITHUB_REPOSITORY", "brystar-mep/guardian-pi")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    download_base = os.environ.get("GUARDIAN_PI_DOWNLOADS",
                                   f"https://github.com/{repository_name}/releases/download/")
    try:
        with tempfile.TemporaryDirectory(prefix="guardian-pi-") as work:
            repository = Repository(GitHub(os.environ["GH_TOKEN"], api), repository_name)
            if args.action == "blocklist":  # the blocklist key alone: this run never holds the release key
                signer = Signer(os.environ.get("PI_BLOCKLIST_KEY", ""), Path(work), BLOCKLIST_KEY,
                                BLOCKLIST_CONTEXT, "PI_BLOCKLIST_KEY")
                print(f"blocklist key (public): {signer.public}")
                message = publish_blocklist(repository, GitHub(os.environ["GUARDIAN_READ_TOKEN"], api), signer,
                                            args.run_id, Path(work), download_base)
                print(message)
                return 0
            signer = Signer(os.environ.get("PI_RELEASE_KEY", ""), Path(work), RELEASE_KEY)
            print(f"release key (public): {signer.public}")
            if args.action == "publish":
                message = publish(repository, GitHub(os.environ["GUARDIAN_READ_TOKEN"], api), signer,
                                  args.run_id, Path(work), download_base)
            elif args.action == "promote":
                message = promote(repository, signer, args.tag)
            else:
                message = resign(repository, signer, {"refresh": None, "pause": True, "resume": False}[args.action])
    except (PublishError, KeyError, OSError) as error:
        print(f"publish: {error}", file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
