# Dependency-verification boundaries

Preserve provenance for the base and candidate separately. Do not infer that
an advisory was resolved from a version bump, or that tests ran when evidence
is missing. Do not present results as proof of security or unchanged behavior.

The verifier observes existing commits, does not decide whether to merge, and
must not run untrusted repository code on the host or with write credentials.
