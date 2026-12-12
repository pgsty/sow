# SOW - Software Object Warehouse

[![Website: sow.pgsty.com](https://img.shields.io/badge/Website-sow.pgsty.com-slategray?style=flat&logo=cilium&logoColor=white)](https://sow.pgsty.com)
[![Docs](https://img.shields.io/badge/Docs-sow.pgsty.com%2Fdocs-slategray?style=flat)](https://sow.pgsty.com/docs/)
[![Version: 0.9.1](https://img.shields.io/badge/version-0.9.1-slategray?style=flat&logo=github&logoColor=white)](https://github.com/pgsty/sow/tree/v0.9.1)
[![CI](https://img.shields.io/github/actions/workflow/status/pgsty/sow/ci.yml?style=flat&branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/pgsty/sow/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/pgsty/sow?style=flat&logo=go&logoColor=white&color=slategray)](go.mod)
[![License: Apache-2.0](https://img.shields.io/github/license/pgsty/sow?logo=opensourceinitiative&logoColor=green&color=slategray)](LICENSE)

[**sow**](https://sow.pgsty.com) is an open-source RPM / DEB repository manager from [Pigsty](https://pigsty.io).
One self-contained binary turns a directory of packages into a working YUM / APT repository,
and manages curated repositories with signing, snapshots, audit history, and incremental
publication when you need more control.

> "**S**oftware **O**bject **W**arehouse": store once, serve everywhere, ship only what changed.

[Website](https://sow.pgsty.com) | [Docs](https://sow.pgsty.com/docs/) | [Get Started](https://sow.pgsty.com/docs/start/) | [Download](https://sow.pgsty.com/download/) | [Release Notes](https://sow.pgsty.com/release/) | [Discuss](https://github.com/orgs/pgsty/discussions) | [Pigsty](https://pigsty.io) | [中文](https://sow.pgsty.com/zh/)

<a href="https://sow.pgsty.com/"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://sow.pgsty.com/img/sow-architecture-dark.svg">
  <img src="https://sow.pgsty.com/img/sow-architecture-light.svg" alt="SOW architecture: local RPM and DEB files enter one package pool that stores each package body once, the pool is projected as YUM and APT repository views that hold metadata only, and publication uploads only the changed objects to a filesystem or S3 / R2 target.">
</picture></a>


--------

## Get Started

`sow` ships in the Pigsty infra repository for mainstream Linux distros on `amd64` / `arm64`:

```bash
# APT: Debian / Ubuntu and compatible platforms
sudo tee /etc/apt/sources.list.d/pigsty-infra.list > /dev/null <<'EOF'
deb [trusted=yes] https://repo.pigsty.io/apt/infra generic main
EOF
sudo apt update && sudo apt install -y sow
```

```bash
# YUM: RHEL / Rocky / Alma / Anolis and compatible platforms
sudo tee /etc/yum.repos.d/pigsty-infra.repo > /dev/null <<'EOF'
[pigsty-infra]
name=Pigsty Infra for $basearch
baseurl=https://repo.pigsty.io/yum/infra/$basearch
enabled=1
gpgcheck=0
module_hotfixes=1
EOF
sudo dnf makecache && sudo dnf install -y sow
```

> For mainland China users: consider replacing `repo.pigsty.io` with `repo.pigsty.cc`.

Pinned RPM / DEB packages, installer-free tarballs for Linux and macOS, and source builds
are covered on the [download page](https://sow.pgsty.com/download/) and published on
[GitHub Releases](https://github.com/pgsty/sow/releases).

Then point `sow` at a directory of packages:

```bash
sow create ./packages                       # emit YUM / APT repository metadata in place
sow create ./packages --sign-with <KEYID>   # also sign currently unsigned RPMs with a GPG key
```

That directory is now a repository. RPMs become a normal YUM/DNF repository, DEBs become a
flat APT repository, and a mixed directory gets both. Serve it with any static web server.
Run `sow help create` for all options or continue with the
[Quick Start](https://sow.pgsty.com/docs/start/quickstart/).

`sow create --pigsty` removes i386 DEBs, `patroni` 3.0.4 RPMs and DEBs, and
`patroni-etcd` 3.0.4 RPMs. The EL9 subpackage requires the matching main package.
SOW checks exact package names and upstream versions from package metadata
and writes SHA-256 checksums for retained packages to `repo_complete`.
When this marker exists, use `--pigsty` again to rebuild the repository.

For a **single offline bundle**, `--trim` also deletes optional packages in
place. Use it on the packaging directory, with the same explicit package
requests used for the download.

```bash
sow create --pigsty --trim ./packages
sow create --pigsty --trim --protect pinentry-qt --protect 'proj-data-*' ./packages
```

- On RPMs with an EL9 or newer release tag, trim targets `proj-data` and
  `proj-data-*`. It keeps required data packages. DEB `proj-data` stays.
- When `gpg-agent` depends on `pinentry-curses | pinentry` and the curses
  package is available, trim removes alternative DEB providers and their
  exclusive dependencies. Shared and version-locked dependencies stay.
- Repeat `--protect` for package names, DEB virtual names or `./filename`
  patterns. Quote globs to avoid shell expansion. An unmatched filename
  disables optional trimming. Protection applies only to the extra trim rules.

SOW plans removals from the scan in memory, publishes the filtered indexes,
removes the selected packages, then writes `repo_complete`. Omit `--trim`
when other repositories depend on packages in this directory.

For a password-protected signing key, SOW 0.7.0 and later accept
`--passfile /run/secrets/gpg-password`. You can also set `SOW_GPG_PASSFILE`
to that path or configure `passfile` next to a managed signing
`key`. Priority is CLI, per-key config (including legacy `passphrase`), then environment.
Use one nonempty line. SOW strips an optional UTF-8 BOM and a final LF or CRLF,
and preserves spaces and tabs. Regular files, symlinks (including Kubernetes
Secret mounts), and named pipes are supported. A FIFO writer has two seconds to
supply the line and close its end. Store credentials outside published paths.
Signing helpers receive a passphrase file or file descriptor. On failure SOW can
include a short diagnostic from up to 4 KiB of helper stderr. For flat RPMs,
`--sign-with` selects the key and enables signing.
Signing and recovery commands share this interface; check `sow help COMMAND` in
your installed binary and see
[password files](https://sow.pgsty.com/docs/reference/config/#passfile) for the full contract.

Flat `create` and `prune` skip unreadable packages, malformed headers and source RPMs
by default. SOW checks the RPM source flag even when a file has been renamed.
It verifies embedded checksums while reading the package. A checksum mismatch
excludes the package from `create` and stops `prune` before deletion.
A format whose candidates all fail keeps its previous index.
`create --strict` rejects bad inputs and conflicting coordinates before writing.
Human output reports warnings on stderr. Successful `--json` commands include
warnings and skipped paths in the stdout envelope and leave stderr empty.
Native RPM 6 signatures (OPENPGP tag 278) are supported for package signing
and verification, including packages carrying several signatures.

Plain `sow create` treats repository metadata as a deterministic result of the directory:
change the inputs and run it again. RPM publication installs and syncs new hash-named
indexes before replacing `repomd.xml`. It retains indexes referenced by the current and
immediately previous distinct `repomd.xml`; unchanged runs preserve that window. After a
successful pointer switch, or a rerun that completes interrupted cleanup, it removes
older SOW hash-named indexes. Other files, including an external `repomd.xml.asc`, stay
untouched and external signatures must be refreshed separately. An existing `repomd.xml`
that lists metadata SOW does not generate, such as comps groups, updateinfo, or modules,
is replaced without it; `create` reports those data types as a warning and in the JSON
`dropped_metadata` field. `prune` rejects such an index instead.

The bounded `.sow-plain-rpm-history.json` file records at most three reference sets so a
rerun can identify the predecessor on either side of an interrupted pointer switch.
It is a retention list, not a publication journal. Missing or corrupt history resets the
window: a changed pointer retains its readable predecessor; an unchanged pointer can
only retain its current indexes. Malformed old `repomd.xml` and corrupt historical indexes
do not prevent rebuilding, but their old reader closure cannot be restored. Symlinks at
SOW-owned metadata paths are rejected, and `create` refuses to run inside a managed `.sow`
workspace or over an interrupted `.sow-prune-repo-complete` marker without `--pigsty`.
Rebuilding with only DEB inputs, or an empty `--pigsty` result, removes SOW RPM metadata
and the retention list.

To remove old versions from a flat RPM repository, use `sow prune`:

```bash
sow prune ./packages --dry-run            # preview superseded RPMs
sow prune ./packages                      # rebuild the index, then delete old RPMs
sow prune ./packages --protect age_18 --protect age_18-llvmjit
```

Prune keeps the highest Epoch/Version/Release per package name and architecture.
`--protect` keeps every version of an exact package name. Use
`--protect=-NAME` for names starting with a dash.
A missing protection name produces a warning. Equal-version RPMs with different
contents keep their whole name/architecture group. `--strict` makes these conflicts,
unmatched protection names, and bad inputs fail before publication. Prune verifies
the replacement before deleting older packages. In a mixed directory it updates
the RPM index and carries forward existing `repo_complete` digests for DEB names
still present. Newly arrived DEBs enter the marker when `create --pigsty` indexes them.
An interrupted prune can be rerun. Managed workspaces, detached metadata signatures
and unsupported RPM metadata require separate handling. `--dry-run` previews the
candidates. `--metadata-timestamp` works as for `create`.
Publishing the result and accommodating clients with cached old indexes remain
part of the publication workflow.


--------

## Features

- **Flat repositories**: `sow create` replaces `createrepo_c`, `dpkg-scanpackages`, and
  `reprepro`. One command indexes RPM and DEB packages in place, with optional GPG signing.
- **One pool, many views**: a managed Repository stores each package body once and projects
  metadata-only Dists for EL, Debian, and Ubuntu, so neither disk nor object storage holds
  duplicate payloads.
- **Explicit state**: Desired membership is separate from Built state, every build publishes
  an immutable Generation, and `sow check` / `status` / `changes` / `log` keep validation
  and history inspectable.
- **Incremental publication**: `sow changes` reports the exact delta and `sow publish`
  uploads only that, to filesystem or Cloudflare R2 (S3-compatible) targets, with atomic
  pointer switches and fail-closed recovery.
- **Self-contained**: one static Go binary (`CGO_ENABLED=0`). No daemon, no database
  service, no language runtime. Linux and macOS, `amd64` and `arm64`.


--------

## Managed workspaces

A managed workspace is for repositories that SOW should
own over time, with explicit membership, policy, signed metadata, immutable snapshots,
audit history, and publication targets:

```bash
sow init ./lab
sow repo new local --workdir ./lab
sow dist new stable --format rpm --workdir ./lab --repo local
sow add ./packages/example.rpm --workdir ./lab --repo local --dist stable
sow check --workdir ./lab --repo local
sow status --workdir ./lab --repo local
sow changes --workdir ./lab --repo local
sow log --workdir ./lab --repo local
```

`sow dist new` inherits all workspace architectures by default. Specify
`--arch amd64` to create only the x86_64 view, or repeat `--arch` for a subset.
Choose the subset at creation time. A built architecture cannot be removed
by editing `sow.yml`, even if the distribution has no packages.

`sow add` and `sow rm` converge the selected Dist to a new Built Generation by default.
If the selected packages would include two equivalent Debian versions for the
same name and architecture (for example `1.0-1` and `1.00-1`), SOW rejects the
batch before changing membership. This also applies with `--skip`.
Ordinary writes verify the generation chain and the latest manifest change.
Run `sow check` to audit every retained manifest and change set.

Configure a `filesystem` or `r2` target in `sow.yml`, then `sow publish TARGET` uploads the
change set, `sow gc` collects unreachable local payloads, and `sow gc TARGET` runs target
maintenance (filesystem targets delete expired candidates conditionally; R2 targets default
to report-only and accept `--delete` for opt-in conditional deletion). `sow help COMMAND` is the
authoritative CLI reference shipped with the binary; machine consumers can rely on the
closed `--json` envelopes and the documented exit-code contract.

Changing a target's public URL with `publish --rebind` checks the published
entry points at the new URL. A failed check on an unchanged generation keeps
the prior binding. For local GC, a newly published package is protected for
the target's cache grace period. Carrying it forward unchanged does not renew
that period. Expired local copies can be collected even after the target is
removed from the configuration. Remote cleanup still requires `sow gc TARGET`
and follows the target's own grace and deletion rules.

New publication grace records use the target's `max_cache_ttl`. Review any existing
`max_cache_ttl: 0s` before upgrading. With zero TTL, superseded objects may be eligible
at the next target GC. Existing records keep their later deletion deadlines.
Public HTTP verification follows CDN redirects and checks the connected address.
When an HTTP proxy would resolve a cross-origin redirect, configure the final
public endpoint directly or route that destination directly.
A signed `rm --check` is a preview. ECDSA and DSA can produce different signature bytes
in a fresh build. Crash recovery reuses the staged or installed metadata.

A workspace accepts either `sow.yml` or `sow.yaml`. With `sow.yml`, an existing
repository directory named `sow.yaml` is supported. If a populated workspace
loses `.sow/workspace.lock`, stop all SOW processes and scheduled jobs for that
workspace. As the workspace owner, exclusively create the empty lock with mode
`0600`, then run `sow init` before restarting jobs.

Upgrading a workspace created by SOW v0.3 or v0.4? Stop writers, back up the workspace,
and run `sow repo migrate REPOSITORY --workdir DIR` once per Repository. Versions 0.5.0 through 0.9.1 use
schema v13 to index pool-path ownership without scanning unrelated publication history;
configuration and public layout stay unchanged. Then run `sow build` and `sow check`:
the updated RPM authentication and APT metadata contracts require one rebuild of affected
Dists. Later unchanged RPMs reuse matching Built evidence instead of repeated payload
verification. Do not reopen the migrated database with an older binary.
Upgrading from v0.5.0 through v0.9.0 to v0.9.1 requires no schema migration or public-layout change.
The current version can resume an interrupted v0.7.1 local GC plan containing
an empty `manifest` array. Binary `.deb` packages
using `control.tar.lzma` are no longer supported since v0.8.0; repack them with `.tar`, `.gz`,
`.bz2`, `.xz`, or `.zst` before importing.
If a Repository migrated by v0.5 or v0.6 reports an invalid transition control target
after a later build, upgrade to v0.7.0 or newer; no manual repair is needed.
A configuration using `passfile` cannot be loaded by v0.6.1 or older; remove those
keys before downgrading.
Publication ordering, recovery, target rebinding, the one-copy boundary,
and RPM leaf export are specified in [Commands](https://sow.pgsty.com/docs/command/) and
[Design Records](https://sow.pgsty.com/blog/design/).


--------

## Build

Building from source requires Go 1.27.5 or newer. Repository signing also requires
a usable GPG installation and key.

```bash
make build          # write the binary to bin/sow
make test-core      # focused repository-manager tests
make test           # all Go packages plus the patched RPM module
make check          # format, module, vet, core tests, and patched RPM tests
make release-local  # GoReleaser snapshot archives and packages under dist/
```

GitHub Actions runs regular checks in `CI` and Docker-backed client / S3 coverage in
`Integration`. Pushing an exact semantic-version tag creates a draft GitHub release after
the tag is validated against `main`, the source version, and the changelog; publishing that
draft is a separate manual decision. Maintainers can also run a read-only check against
hosted Cloudflare R2 with `make test-r2-live` (see the `SOW_REAL_R2_*` variables in
`internal/r2/cloudflare_integration_test.go`).

Before tagging, require successful `CI` and `Integration` runs for the exact
release commit. Inspect the draft archives and packages, their checksums and
`sow version` output before publishing the Release. Enable the website's pinned
download links only after that Release is public and its assets are available.


--------

## About

The authoritative user documentation lives in [SOW Docs](https://sow.pgsty.com/docs/);
dated architecture decisions live in [Design Records](https://sow.pgsty.com/blog/design/).
Historical implementation and verification material remains attached to versioned source
tags rather than a second documentation tree in this repository.

SOW is built by the [Pigsty](https://pigsty.io) team ([pgsty](https://github.com/pgsty)), alongside:

- [pigsty](https://github.com/pgsty/pigsty) — open-source PostgreSQL distribution with HA, PITR, IaC, monitoring, and hundreds of extensions
- [pig](https://github.com/pgsty/pig) — PostgreSQL and extension package manager for EL / Debian / Ubuntu
- [silo](https://github.com/pgsty/silo) — S3-compatible object storage, a community-maintained MinIO fork

SOW is licensed under the [Apache License, Version 2.0](LICENSE). Bundled third-party
components remain under their respective licenses.
