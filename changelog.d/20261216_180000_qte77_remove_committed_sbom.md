### Removed

- The SBOM workflow (`sbom.yaml`) and the SBOM files it committed to `docs/SBOM/`.
  GitHub exports a current SBOM of the repository from the dependency graph on request.
- The `docs/SBOM/` exclusion in `osv-scanner.yaml`; the scan uses the action's default arguments again.

The SBOM attached to each release and its attestation stay (`publish-release.yaml`).
