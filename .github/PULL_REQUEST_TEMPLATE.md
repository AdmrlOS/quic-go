Briefly describe what this changes and why.

- Changes to an existing AdmrlOS patch: say which patch (see "AdmrlOS patches" in README.md).
- Keep functional changes in upstream's import path, below the module rename commit; never edit the rename commit by hand, regenerate it with `tools/admrl/rename-module.sh`.
- Include tests for the behavior you change.
- Fixes that also apply to upstream quic-go are better proposed [upstream](https://github.com/quic-go/quic-go).
