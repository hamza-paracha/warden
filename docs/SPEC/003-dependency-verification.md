# SPEC 003: Verify a dependency-remediation change

A version bump and passing tests do not tell reviewers whether the intended
advisory was resolved. See [the verification guide](../VERIFICATION.md) for
the supported workflow.

Treat repository installation and test scripts as untrusted code unless the
operator explicitly trusts them. Do not run untrusted PR code on a privileged
workflow or with write credentials.

Live advisory responses can change, and tests cover only the behavior they
exercise. Verification informs a human merge decision; it is not a guarantee
that the application is secure or functionally unchanged.
