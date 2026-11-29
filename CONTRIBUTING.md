# Contributing

1. Create a virtual environment and install `requirements.txt`.
2. Run `pytest -q` before and after changes.
3. Add tests for new detection rules and scope enforcement.
4. Never add live credentials, real customer evidence, or unauthorized targets to fixtures.
5. Document each rule's observation, confidence, severity rationale, false-positive conditions, and remediation.
6. Keep intrusive validation disabled by default and limited to isolated labs with explicit authorization.
