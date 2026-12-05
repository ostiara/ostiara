# Releasing

Creating a GitHub release with a `v*` tag runs `.github/workflows/release.yml`, which publishes:

| Job | Publishes | Signed |
|---|---|---|
| `image` | `ghcr.io/ostiara/ostiara:<version>` (amd64, arm64) with SBOM and provenance | cosign, by digest |
| `cli` | `ostiara` archives for macOS, Linux, Windows, attached to the release, and the Homebrew cask in `ostiara/homebrew-tap` | cosign, the checksums |
| `chart` | `oci://ghcr.io/ostiara/charts/ostiara:<version>` | cosign, by digest |

## Cut a release

```bash
gh release create v0.2.0 --title v0.2.0 --notes-file notes.md   # the workflow adds the downloads
```

The chart's `version` and `appVersion` are set from the tag, and the CLI and image report it
(`ostiara version`).

## One-time setup

- **Homebrew tap:** create a fine-grained token with *Contents: read and write* on
  `ostiara/homebrew-tap` only, and save it as the repository secret `HOMEBREW_TAP_GITHUB_TOKEN`.
  Without it, the release still works and the cask isn't updated.
- **Public packages:** after the first release, set both `ostiara` (image) and `charts/ostiara`
  (chart) to Public in each package's settings, so clusters can pull them without credentials.
