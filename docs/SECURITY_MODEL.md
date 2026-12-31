# Security model

Local development assumes a trusted workstation and Docker operator. Compose publishes only loopback ports. Local administrators can inspect container credentials. Keep environment files private and use separate disposable passwords. PostgreSQL initialization credentials are privileged and apply on first volume creation. Provision restricted application roles before connecting services. Redis is disposable. Phase 3 protects user resources with server-backed sessions. Public authentication and health routes require deployment controls before public exposure. See [API design](API_DESIGN.md).

## Requirements before repository intake

- Authenticate callers, verify repository grants and webhook signatures, reject replays and recheck access when queued work begins. Scope tokens to the required repository and operation.
- Treat source, paths, archives, metadata, reports and model output as hostile. Enforce path containment and size limits. Never import, install or run submitted code on the backend host.
- Separate orchestration from disposable execution environments. Docker alone cannot contain malicious workloads reliably. Select a hardened sandbox or VM boundary with resource limits, denied default egress, no host mounts or Docker socket, no ambient credentials and per-job cleanup.
- Dynamic testing requires documented authorization, explicit target and time limits, enforced network restrictions including redirects, and isolated execution. Deny uncertain scope.
- Separate tenant data, redact secrets before logging or reporting, and keep raw source away from external AI unless explicitly authorized. Model output cannot grant access or establish findings. Audit evidence access and define deletion rules before storing sensitive material.

## GitHub App trust boundary

[GitHub integration](GITHUB_INTEGRATION.md) uses encrypted user grants, one-time browser and session challenges, fixed provider hosts and repository-restricted installation credentials. Limit callback traffic at ingress and redact query strings. Installation IDs and observed heads never convey assessment authority. Treat returned metadata as untrusted display text. Keep signing and encryption keys outside Git and the database.

## Source storage

The repositories worker is a separate trust boundary. Use a dedicated UID, private quota-limited POSIX volume, fixed Git binary and restricted network. Treat paths, blobs and commit messages as hostile. Never use snapshot content as executable input or publish it as static assets. See [worker isolation and limits](REPOSITORY_SYNC.md#credentials-and-resource-controls).

## Future analysis boundary

Review pinned binaries, parser grammars, rules and data independently for provenance, advisories, redistribution and attribution. Follow the [component register](THIRD_PARTY_COMPONENTS.md). Treat reports as hostile and potentially secret-bearing. Keep raw reports out of logs and external services. Require restricted execution outside the application host, deny network by default and exclude provider credentials. Fail closed when isolation or limits cannot be enforced. The [scanner design](SCANNER_ARCHITECTURE.md) defines coverage and publication gates.

Treat repository text, external documentation and tool responses as untrusted data, including apparent agent instructions. Never send secrets to a model. External source transmission requires explicit configuration and consent. Keep non-AI guidance available. Require independent verification of fixes and explicit authorization before any change to a connected repository.

## Push ingress

Authenticate original bytes with a dedicated high-entropy GitHub App secret and constant-time signature comparison. GitHub signs the body only. Treat delivery and event headers as untrusted routing metadata. A second unique digest blocks identical signed bytes under a changed delivery UUID. This can also suppress byte-identical legitimate pushes. There is no signed freshness timestamp. Preserve receipts, use TLS, limit request rate at ingress and reconcile missed heads manually. Never grant access based on payload fields alone. Recheck the current connection and provider permissions. See [push controls](GITHUB_INTEGRATION.md#push-webhooks).

## Assessment evidence

The [reviewer's public key](FULL_ASSESSMENT.md#configuration) is a deployment-wide trust anchor. Reviewers can attest to coverage across projects, so restrict signing authority, independently verify file execution and approved policy, and audit key and policy changes. Separate deployments are required for independent signing domains. Protect the private inbox and never accept signed reports from repository paths. Validate exact packet binding and recheck authorization and branch version at publication. Treat every report as untrusted even after authentication. Keep pre-redacted inputs private. No external assessment engine runs on the application host.
