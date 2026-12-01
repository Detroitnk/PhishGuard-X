# Task Manifests

Manifests in this directory list allowlisted action names only. They cannot
contain shell commands, executable paths, environment variables, container
names, or approval flags.

Example:

```json
{
  "schemaVersion": 1,
  "description": "Optional human note",
  "operations": [
    { "action": "Diagnostics" },
    { "action": "DockerCheck" },
    { "action": "Test" }
  ]
}
```

Rules enforced by the runner:

- The manifest must resolve under this directory.
- At most 32 operations.
- Each entry has exactly one `action` field.
- Unknown, unimplemented, category C, and duplicate actions are rejected.
- `-Approve` or interactive approval is still required for category B.

Run a manifest from ordinary Medium-integrity PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ..\PhishGuard-X-DevRunner.ps1 -ManifestFile .\task-manifest.example.json
```

Generated `*.json` manifests are ignored by Git except the example. Do not
store credentials in a manifest; the schema rejects extra fields anyway.