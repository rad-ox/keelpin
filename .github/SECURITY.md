# Security

Keelpin reports what held for the exact versions, environments, and fixtures tested. Neither a comparison nor an `evidence/1` handoff authorizes a merge, release, upgrade, or deletion.

## Trust boundary

- Only run fixtures and install local artifacts from sources you trust. Digest pins identify bytes; they do not prove that the bytes are safe. The isolated runners and network guards are not an OS sandbox.
- Keep the opt-in cache outside the consumer checkout and under your control. Do not share a writable cache across trust boundaries.
- Verify reports against the consumer-owned lock and expected inputs before relying on them. Keep owner decisions outside generated evidence.

## Private reporting

Report concerns privately to `rad-ox@users.noreply.github.com`. Include the Keelpin version, affected boundary, impact, and a minimal sanitized reproduction. Do not send credentials, keys, or private artifacts; coordinate disclosure before publishing details.
