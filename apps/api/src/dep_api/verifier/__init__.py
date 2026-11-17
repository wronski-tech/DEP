"""DEP verifier: tests the exact commit of a task in sandbox containers on the runner host.

Runs as its own system user (dep-verifier), separate from the Amp runner (amp-runner) and the publisher
(dep-publisher). It holds a read-only upstream key and a verifier token for DEP's internal API; it holds
no fork key and no GitHub App key. Entry point: `python -m dep_api.verifier`.
"""
