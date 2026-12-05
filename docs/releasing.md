# Making a release

A release is a zip of what users need, with no build and no Docker: the programs from `out/` and the scripts, in this
repository's own layout, so the scripts work from the unzipped folder as from a clone. `release.sh` packs it; the
pipeline in `.github/workflows/release.yml` builds and publishes it on GitHub. Our own code only: the macOS programs
link against `test/libSystem.tbd` (a list of names) and use Apple's libraries from the user's own macOS root at run
time.

## Each release

```powershell
git tag v0.2.0
git push origin v0.2.0
```

The pipeline (GitHub's `ubuntu-latest` runner; the GPU part's Rust build makes it take longer) checks out the tag, runs the same command as a
local build (`build.sh` and `release.sh v0.2.0` in the `mstorsjo/llvm-mingw` image), makes the release for the tag if
there is none (a pre-release for `v0.*` and tags with a `-`), and attaches `xnuwin-v0.2.0-windows-x64.zip` and its
`.sha256`. Edit the release's notes on GitHub afterwards. Run by hand (Actions > release > Run workflow), it only
builds, and keeps the zip with the run: a check that the pipeline still works.

## The GPU download

The same run also builds `gpu/` (see [gpu/README.md](../gpu/README.md)): the Rust image (`gpu/docker`), the bridge
with metal2vulkan in it (`gpu/scripts/build-bridge.sh`), the plugin and tests (`gpu/build.sh`), and packs them with
`gpu/release.sh` as `xnuwin-gpu-v0.2.0-windows-x64.zip` (unzipped into the same folder as the main zip), with its
`.sha256`. The bridge is GPL-2.0-or-later, built with metal2vulkan: so the release also carries the exact source it
was built from, `xnuwin-gpu-v0.2.0-source-metal2vulkan.tar.gz` (about 300 MB), as the GPL asks of whoever passes the
binary on. The main zip has none of it and stays MIT.

## The same, by hand

```powershell
docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh -c "sh build.sh && sh release.sh v0.2.0"
```

gives `out\release\xnuwin-v0.2.0-windows-x64.zip`. To try it as a user would: unzip it somewhere else, then run
`tools\install-macos.ps1` (or `tools\setup-session.ps1` on a root you have) and `tools\start-session.ps1` from the
unzipped folder.

## The build image

The workflow names the image by its digest, so every release is built with the same compilers. To move to a newer
`mstorsjo/llvm-mingw`, build and test with it locally first, then put its digest in the workflow:

```powershell
docker pull mstorsjo/llvm-mingw:latest
docker image inspect mstorsjo/llvm-mingw:latest --format '{{index .RepoDigests 0}}'
```
