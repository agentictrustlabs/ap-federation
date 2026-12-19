# 458 • Foundation source release

Identify the Agentic Primitives Foundation as steward and apply MIT terms to authorized original
software. Preserve third-party attribution, repository and deployment identifiers, existing package
pins and private publication settings. Ship the OpenAC and project notices in the verifier, keep
the digest and key checks in place, restrict the Docker context to build inputs and gate release
metadata in CI. Treat the scene renderer, art and external parameters as separate provenance checks.

## Private dependency review

The isolated release candidate pins an exact private evaluation build through the developer kit.
The old scorer must not resolve through the CLI, application, or any transitive package. Reinstall
with the frozen lock and verify the resolved versions. Keep this build and its source archive private.
An approved public replacement and refreshed lock, notices, integration tests and deployment review
are required before distribution. Never fall back to the historical version on an install failure.

The snapshot omits operator Worker configuration. Start with `wrangler.example.toml` and provide
your own bindings, routes, migrations, environment values and accounts. Treat any demonstration
addresses or identifiers as public. A local test cannot establish that a past key was revoked.

## Worker deployment boundary (Core 448 §0, §D, §P)

- Check the template and each Worker TOML before a release build. Require one explicit,
  declared environment for every package deployment and secret upload. Reject unreviewed
  configuration overrides, retained variables, demo signing material and enabled demo
  authentication. Validate every binding name before the first upload. Never log values.
- Preserve local Worker development and isolated tests. An offline check cannot verify
  remote secrets or chain authority. Operators must check both before any production use.

## Custodian credentials

Keep any demo roster public-only. Reject private signing fields in public manifests
and reject key material in the roster. A failed check reports only the path.
Keep local secret files outside source archives.

## Supplemental notices

Keep version-specific notices omitted by automated package scans in the curated
notices. Deliver them alongside the generated appendix. Verify the package
versions, license elections and upstream notices on each dependency change.

## Workflow controls

Apply spec 448 rule 12 to all workspace installs in CI and scheduled checks. Require the
tracked lockfile, a frozen install with lifecycle scripts disabled, actions pinned by full
commit and read-only repository access. Keep checkout credentials out of subsequent commands.
A failing command must fail the job even when its output is saved for review. Verify these
properties offline before the install step. This covers checked-in workflows only.
