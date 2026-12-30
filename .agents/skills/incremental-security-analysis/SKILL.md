---
name: incremental-security-analysis
description: Scope a SecureLen baseline or incremental security review.
---

For an initial review or missing trustworthy baseline, establish repository-wide coverage. Confirm trusted base and head object IDs from review metadata. For a PR use git merge-base BASE HEAD then git diff --name-status -M MERGE_BASE HEAD and inspect full patches. For a recorded baseline compare its tree directly with HEAD. Include staged, unstaged and untracked work for local reviews. Missing history requires explicit coverage limits.

Inspect additions and edits, both rename paths and protections lost through deletion. Follow callers, dependencies, data flows and trust boundaries beyond changed lines. Widen for auth, dependencies, architecture or uncertain reachability. Compare introduced and affected findings against authorized private history. Preserve identifiers and status until remediation is verified. Never infer resolution from an absent diff. This is review guidance only.
