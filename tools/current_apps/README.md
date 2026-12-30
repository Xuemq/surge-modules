# Current app sources — reference-only preflight

This directory is independent of the existing fmz and three-source publishers.
It is the first stage of an app-module consolidation workflow: it verifies the
public native Surge source files against pinned SHA-256 and Git blob digests,
without storing or publishing third-party modules or scripts.

The manifest uses eight verified public file references. It does not contain
a device profile, module argument values, private subscription URLs, account
details or credentials. Sources with an explicit no-repackaging restriction
(JD/PDD) remain standalone. The other sources have no established redistribution
license for a combined public release; no additional permission is asserted.

## Run

```sh
python3 -m unittest discover -s tools/current_apps -v
python3 tools/current_apps/audit.py
```

The independent GitHub Actions check is read-only, runs weekly and on manual
dispatch, and records source changes without distributing contents. A source
change or failed retrieval is a review blocker, not an automatic publish.

## Promotion requirements (not yet satisfied)

- Confirm each additional source's public canonical URL and permission for
  redistribution; retain attribution and notices. Do not republish sources
  that restrict reposting or secondary packaging.
- Resolve required module arguments without transferring private settings.
- Compare every contribution by section with the installed baseline and verify
  original effective ordering across modules. The existing three-source
  module is not a drop-in replacement for these app-specific modules.
- Remove only proven exact redundant entries; preserve all unique rules,
  rewrites, scripts, arguments, Host mappings and their effective precedence.
  Reject changed certificate, DNS, General, HTTP-engine, MITM or access scope.
- Preserve the working subscription/phone configuration; install a separate
  candidate only after proving a rollback path, and validate before disabling
  the original modules. Static identity is not proof of in-app ad blocking.
- New reviewed sources must use an independent reviewed manifest/build gate;
  do not weaken the existing two publishers' safety checks.

This workflow is deliberately not a third published subscription. It is an
audit checkpoint pending source rights and live equivalence review.
