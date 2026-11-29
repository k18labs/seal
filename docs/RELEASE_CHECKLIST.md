# Release checklist

Use this checklist before publishing a production release.

## Current decision and scope (2026-11-29)

**Decision: HOLD production `v1.0.0`.** Do not create a production tag or publish a release until a maintainer makes a fresh go decision. No `v1.0.0` tag or GitHub Release currently exists. The qualified external review report is not included in the repository; the existing maintainer report of no blocking findings is not a substitute for the report itself.

The proposed production release contents are six platform archives, their SHA-256 sidecars, `seal-sbom.json`, and GitHub build provenance attestations for all seven artifacts. No detached Seal signature or Seal release signing public key is included in this scope.

| Operating system | Rust target | Archive |
| --- | --- | --- |
| Linux x86-64 | `x86_64-unknown-linux-gnu` | `seal-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `seal-aarch64-unknown-linux-gnu.tar.gz` |
| macOS x86-64 | `x86_64-apple-darwin` | `seal-x86_64-apple-darwin.tar.gz` |
| macOS ARM64 | `aarch64-apple-darwin` | `seal-aarch64-apple-darwin.tar.gz` |
| Windows x86-64 | `x86_64-pc-windows-msvc` | `seal-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `aarch64-pc-windows-msvc` | `seal-aarch64-pc-windows-msvc.zip` |

### Verification and trust inputs

- A `.sha256` sidecar is a consistency check only; when fetched beside an archive, it is not an independent trust source.
- Authenticate release build provenance with GitHub's attestation verifier, pinning both repository and signer workflow: `gh attestation verify <artifact> --repo k18labs/seal --signer-workflow k18labs/seal/.github/workflows/release.yml`. This trusts GitHub's Actions/OIDC attestation identity and the named repository/workflow; it remains dependent on GitHub and is not a separately hosted publisher channel.
- No Seal release signing key or fingerprint is established. Do not treat a key bundled with an artifact as trusted. If Seal signatures are added later, publish the key fingerprint through a separately authenticated channel before relying on them.

### Candidate evidence checked

The `v1.0.0-rc.1` tag resolves to commit `b92b8ce88e31ca6722b0370612063bc01176adbf`. Release-candidate workflow run [46028323702](https://github.com/k18labs/seal/actions/runs/46028323702) completed successfully on 2026-11-27 for that commit. On 2026-11-29, the six archived artifacts and `seal-sbom.json` were downloaded to a separate temporary directory; all six archive sidecar digests matched, and all seven provenance attestations verified with the repository and signer-workflow constraints above. This confirms RC artifacts only; it does not pass the production release checklist or replace a clean-machine installation check.

## Production release checklist

- [ ] Confirm the release version in `Cargo.toml`, `Cargo.lock`, and the annotated tag.
- [ ] After HOLD is lifted, confirm the exact assets, supported targets, verification channels, and release notes still match the approved scope above.
- [ ] Review the exact source commit and changelog; ensure the working tree is clean.
- [ ] Run formatting, locked tests, and clippy; require all supported CI targets to pass.
- [ ] Build the supported archives and SBOM from the tagged commit.
- [ ] Verify archive checksums and GitHub artifact attestations from a separate checkout.
- [ ] Verify checksum, provenance, and any supplied Seal signatures from a clean machine; confirm each trust input comes from the channel documented above.
- [ ] Verify installation and signature examples from a clean machine and document all commands.
- [ ] Review known limitations, especially the lack of an atomic filesystem snapshot and the absence of a full independent implementation audit.
- [ ] Confirm release notes describe supported targets and the exact verification procedure.
- [ ] After publishing, verify the release page, archive links, checksums, and provenance again.

Production release publication and the `v1.0.0` tag remain a separate maintainer go decision; the current recorded decision is HOLD.
