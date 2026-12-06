# BryStar Guardian for Raspberry Pi: releases

Signed system images for the BryStar Guardian home-network filter on a Raspberry Pi 5, from BRYSTAR MEP India
Pvt. Ltd. The source is private; this repository only publishes and signs releases. Until the product launches,
releases are for BryStar's own testing.

## A new Pi

Download `guardian-<version>-<build>.img.xz` from the newest release marked **Latest**, write it to a microSD
card with Raspberry Pi Imager (*Choose OS → Use custom*), connect the Pi to your router by Ethernet and power
it on. The admin page is at `http://guardian.local:8080`.

## Updates

A Pi checks once a night, between 01:00 and 05:00 IST, and asks for nothing but a public file: no account, no
device ID. It writes a new release into its spare slot, restarts into it once, and keeps it only if its
self-test passes; otherwise it goes back to the version it had. It never installs an older build.

| File | What |
| --- | --- |
| `channels/stable.json` | the release every Pi installs; new releases roll out over 72 hours |
| `channels/beta.json` | every new release at once, for Pis set to Beta on their admin page |
| `boot.vfat.gz`, `system.erofs` | a release's two slot images |
| `release.json` | the release as first signed for the beta channel |
| `packages.txt`, `sbom.spdx.json` | every Debian package in the image, and the full software bill of materials |
| `brystar-guardian_*.deb` | the Guardian package inside the image |

A channel file is `{"format": 1, "manifest": <base64>, "signature": <base64>}`. The signature is Ed25519 over
`guardian-sign-v1`, a zero byte, the byte 10, `pi-release`, then the manifest's bytes. The manifest names each
slot image's address, size and SHA-256. Pis accept two keys (Ed25519, raw, base64):

| Key | Public half | Private half |
| --- | --- | --- |
| Release | `ds+BoVeGfU5lazJWRjoz9CKah+PJmWk0wYP8OBRfsdQ=` | the environments `pi-release` and `pi-control` |
| Recovery | `6iZWFjb2Mk/5f3xRiMlOEHmfNWYY9QHmLFhwow4Jilk=` | offline only; it can sign a release that brings a new release key |

## Category lists

Pis also read `channels/blocklist.json` every 6 hours: the same kind of channel file, signed with context
`pi-blocklist` by a key of its own, which signs nothing else and cannot sign a release (nor the release key a
list). Its manifest names the newest bundle in the `blocklist` release, `blocklist-<version>.bin`, with its
size, SHA-256 and the licence and credit of each list in it. Pis never install an older version.

| Key | Public half | Private half |
| --- | --- | --- |
| Blocklist | `GHDsPOpNryMH2rZP3AAzENvaI8KoCmVDY3ZZeKTwA6Q=` | the environment `pi-release`, as `PI_BLOCKLIST_KEY`; a copy offline |

## Source code

The images contain programs under the GNU GPL and other licences, listed in each release's `sbom.spdx.json`.
For three years after we distribute a release, BRYSTAR MEP India Pvt. Ltd. will give anyone who asks the
complete corresponding source code of those programs, at no more than our cost of physically providing it.
Write to info@brystar.in and name the release tag.

## How releases are made

- `publish.yml` (started by Guardian's CI): takes the `pi-release` artifact of a finished, successful run of
  Guardian's `main` (`ci.yml` for new code, `pi-security.yml` for the weekly rebuild of the stable code with
  Debian's security updates), hashes it, publishes the release and signs the beta channel file; a security
  rebuild of the stable code also goes to stable. `refresh` signs the channel files again with a new expiry.
- `publish.yml blocklist` (started by Guardian's `blocklist.yml`, weekly and when the lists change): takes the
  `blocklist` artifact of a finished, successful run on `main`, checks it against its report and the run, and
  publishes it; if no name changed, it signs the published bundle again with a new expiry. It keeps the newest
  four bundles. Such a run gets the blocklist key only.
- `control.yml` (Ridvik, approved in the `pi-control` environment): promote a release to stable, pause or
  resume both channels.
- The signing key is a secret of the environments `pi-release` and `pi-control`, which only `main` may use.
