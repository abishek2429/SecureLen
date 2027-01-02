# Third-party components and attribution register

Reviewed 2026-12-30 for Prompt 06A. SecureLen retains its existing Apache-2.0 LICENSE. This is an engineering inventory, not redistribution clearance. See [selection rationale](OPEN_SOURCE_STRATEGY.md) and [existing locks](../backend/uv.lock).

## Candidates reviewed in 06A

Links lead to official repositories, stable release records, default-branch license files and repository advisories. Last push is the repository timestamp, not a guarantee of maintenance. Release assets count those carrying digest metadata out of all uploaded assets. No artifact was downloaded during 06A. See the separate [07 fixture checks](#prompt-07-fixture-artifacts). Recheck license text at the exact tag, resolve immutable hashes and verify signatures or attestations before use. GitHub advisory counts are the first public page only (30 maximum). Zero is not a clean security assessment. Examples link to affected-version details and are not claims that the latest release is affected.

| Component | Last push | Release and date | Digests | License and notice group | Advisory page |
|---|---|---|---|---|---|
| [semgrep/semgrep](https://github.com/semgrep/semgrep) · CE CLI | 2026-12-30 | [v1.190.0](https://github.com/semgrep/semgrep/releases/tag/v1.190.0) 2026-12-17 | 0/0 | [LGPL-2.1](https://github.com/semgrep/semgrep/blob/develop/LICENSE) | [0](https://github.com/semgrep/semgrep/security/advisories) |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) · CLI | 2026-12-09 | [v8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) 2026-03-21 | 11/11 | [MIT](https://github.com/gitleaks/gitleaks/blob/master/LICENSE) | [0](https://github.com/gitleaks/gitleaks/security/advisories) |
| [google/osv-scanner](https://github.com/google/osv-scanner) · CLI | 2026-12-30 | [v2.8.1](https://github.com/google/osv-scanner/releases/tag/v2.8.1) 2026-12-22 | 8/8 | [Apache-2.0](https://github.com/google/osv-scanner/blob/main/LICENSE) | [0](https://github.com/google/osv-scanner/security/advisories) |
| [PyCQA/bandit](https://github.com/PyCQA/bandit) · Python CLI | 2026-12-13 | [1.9.4](https://github.com/PyCQA/bandit/releases/tag/1.9.4) 2026-02-25 | 0/0 | [Apache-2.0](https://github.com/PyCQA/bandit/blob/main/LICENSE) | [0](https://github.com/PyCQA/bandit/security/advisories) |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) · CLI | 2026-12-30 | [v0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) 2026-12-01 | 47/47 | [Apache-2.0](https://github.com/aquasecurity/trivy/blob/main/LICENSE) | [5](https://github.com/aquasecurity/trivy/security/advisories) |
| [tree-sitter/tree-sitter](https://github.com/tree-sitter/tree-sitter) · native parser | 2026-12-30 | [v0.27.3](https://github.com/tree-sitter/tree-sitter/releases/tag/v0.27.3) 2026-12-14 | 21/21 | [MIT](https://github.com/tree-sitter/tree-sitter/blob/master/LICENSE) | [0](https://github.com/tree-sitter/tree-sitter/security/advisories) |
| [tree-sitter/py-tree-sitter](https://github.com/tree-sitter/py-tree-sitter) · Python binding | 2026-12-20 | [v0.27.0](https://github.com/tree-sitter/py-tree-sitter/releases/tag/v0.27.0) 2026-11-23 | 0/0 | [MIT](https://github.com/tree-sitter/py-tree-sitter/blob/master/LICENSE) | [0](https://github.com/tree-sitter/py-tree-sitter/security/advisories) |
| [xberg-io/tree-sitter-language-pack](https://github.com/xberg-io/tree-sitter-language-pack) · native bundle | 2026-12-30 | [v2.3.0](https://github.com/xberg-io/tree-sitter-language-pack/releases/tag/v2.3.0) 2026-12-27 | 98/98 | [MIT](https://github.com/xberg-io/tree-sitter-language-pack/blob/main/LICENSE) | [1](https://github.com/xberg-io/tree-sitter-language-pack/security/advisories) |
| [python-grimp/grimp](https://github.com/python-grimp/grimp) · Python API | 2026-12-30 | [3.21 (PyPI)](https://pypi.org/project/grimp/3.21/) | 0/0 | [BSD-2-Clause](https://github.com/python-grimp/grimp/blob/main/LICENSE) | [0](https://github.com/python-grimp/grimp/security/advisories) |
| [sverweij/dependency-cruiser](https://github.com/sverweij/dependency-cruiser) · Node CLI | 2026-12-30 | [v18.9.1](https://github.com/sverweij/dependency-cruiser/releases/tag/v18.9.1) 2026-12-08 | 0/0 | [MIT](https://github.com/sverweij/dependency-cruiser/blob/main/LICENSE) | [0](https://github.com/sverweij/dependency-cruiser/security/advisories) |
| [networkx/networkx](https://github.com/networkx/networkx) · Python API | 2026-12-30 | [networkx-3.7](https://github.com/networkx/networkx/releases/tag/networkx-3.7) 2026-09-21 | 0/0 | [BSD-3-Clause](https://github.com/networkx/networkx/blob/main/LICENSE.txt) | [0](https://github.com/networkx/networkx/security/advisories) |
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) · reference | 2026-12-30 | [v0.7.2](https://github.com/BaaRai/ARTEX/releases/tag/v0.7.2) 2026-12-14 | 7/7 | [AGPL-3.0](https://github.com/BaaRai/ARTEX/blob/main/LICENSE) | [30+](https://github.com/BaaRai/ARTEX/security/advisories) |
| [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo) · REST export | 2026-12-30 | [3.6.300](https://github.com/DefectDojo/django-DefectDojo/releases/tag/3.6.300) 2026-12-28 | 5/5 | [BSD-3-Clause](https://github.com/DefectDojo/django-DefectDojo/blob/master/LICENSE.md) | [30+](https://github.com/DefectDojo/django-DefectDojo/security/advisories) |
| [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) · lab API | 2026-12-29 | [v2.17.1](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1) 2026-11-29 | 9/9 | [Apache-2.0](https://github.com/zaproxy/zaproxy/blob/main/LICENSE) | [0](https://github.com/zaproxy/zaproxy/security/advisories) |
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) · lab target | 2026-12-22 | [v20.5.0](https://github.com/juice-shop/juice-shop/releases/tag/v20.5.0) 2026-11-28 | 24/24 | [MIT](https://github.com/juice-shop/juice-shop/blob/master/LICENSE) | [0](https://github.com/juice-shop/juice-shop/security/advisories) |
| [openai/skills](https://github.com/openai/skills) · reference | 2026-10-28 | No latest GitHub release | 0/0 | [per skill](https://github.com/openai/skills#license) | [0](https://github.com/openai/skills/security/advisories) |
| [openai/codex-security](https://github.com/openai/codex-security) · SDK reference | 2026-12-30 | [action-v0.17.0](https://github.com/openai/codex-security/releases/tag/action-v0.17.0) 2026-12-23 | 2/2 | [Apache-2.0](https://github.com/openai/codex-security/blob/main/LICENSE) | [0](https://github.com/openai/codex-security/security/advisories) |

aquasecurity/trivy — [GHSA-q3fv-x8vg-qqm4](https://github.com/aquasecurity/trivy/security/advisories/GHSA-q3fv-x8vg-qqm4), [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)

xberg-io/tree-sitter-language-pack — [GHSA-2r66-mx56-cpj6](https://github.com/xberg-io/tree-sitter-language-pack/security/advisories/GHSA-2r66-mx56-cpj6)

BaaRai/ARTEX — [GHSA-hcmg-76vw-8c4v](https://github.com/BaaRai/ARTEX/security/advisories/GHSA-hcmg-76vw-8c4v), [GHSA-6w8h-v86c-5jrj](https://github.com/BaaRai/ARTEX/security/advisories/GHSA-6w8h-v86c-5jrj)

DefectDojo/django-DefectDojo — [GHSA-9mvf-38ch-rqp3](https://github.com/DefectDojo/django-DefectDojo/security/advisories/GHSA-9mvf-38ch-rqp3), [GHSA-gpvh-hw6p-fx76](https://github.com/DefectDojo/django-DefectDojo/security/advisories/GHSA-gpvh-hw6p-fx76)

Grimp had no latest GitHub release record. The Codex Security tag is for its Action only. NetworkX's file states BSD three-clause even though automated detection returned NOASSERTION. OpenAI Skills is deprecated and requires directory-specific review.

## Installed and declared direct dependencies

See [Prompt 09](#prompt-09-import-graph-dependencies) for graph packages. Python versions from the synchronized environment and uv.lock, frontend versions from [package-lock.json](../frontend/package-lock.json). Licenses below are package metadata, pending artifact and bundled-notice review. Include transitive, native and optional platform packages in a release SBOM. The lockfiles are the full resolution inventories.

| Package | Version | Declared license | Boundary |
|---|---|---|---|
| [fastapi](https://github.com/fastapi/fastapi) | 0.170.5 | MIT | API |
| [uvicorn](https://github.com/encode/uvicorn) | 0.58.0 | BSD-3-Clause | ASGI |
| [pydantic-settings](https://github.com/pydantic/pydantic-settings) | 2.16.4 | MIT | settings |
| [SQLAlchemy](https://github.com/sqlalchemy/sqlalchemy) | 2.0.59 | MIT | ORM |
| [alembic](https://github.com/sqlalchemy/alembic) | 1.20.1 | MIT | migrations |
| [psycopg](https://github.com/psycopg/psycopg) | 3.3.11 | LGPL-3.0-only | driver |
| [argon2-cffi](https://github.com/hynek/argon2-cffi) | 25.1.0 | MIT | hashing |
| [email-validator](https://github.com/JoshData/python-email-validator) | 2.4.0 | Unlicense | validation |
| [celery](https://github.com/celery/celery) | 5.7.0 | BSD-3-Clause | tasks |
| [redis](https://github.com/redis/redis-py) | 8.2.1 | MIT | client |
| [PyJWT](https://github.com/jpadilla/pyjwt) | 2.15.1 | MIT | signing |
| [cryptography](https://github.com/pyca/cryptography) | 51.0.1 | Apache-2.0 OR BSD-3-Clause | encryption |
| [httpx](https://github.com/encode/httpx) | 0.29.0 | BSD-3-Clause | HTTP |
| [pytest](https://github.com/pytest-dev/pytest) | 9.2.0 | MIT | tests |
| [ruff](https://github.com/astral-sh/ruff) | 0.17.8 | MIT | lint |
| [react](https://github.com/facebook/react) | 19.3.1 | MIT | UI |
| [react-dom](https://github.com/facebook/react) | 19.3.1 | MIT | UI |
| [@biomejs/biome](https://github.com/biomejs/biome) | 2.6.12 | MIT OR Apache-2.0 | build/test |
| [@tailwindcss/vite](https://github.com/tailwindlabs/tailwindcss) | 4.3.5 | MIT | build/test |
| [@types/react](https://github.com/DefinitelyTyped/DefinitelyTyped) | 19.3.4 | MIT | build/test |
| [@types/react-dom](https://github.com/DefinitelyTyped/DefinitelyTyped) | 19.3.0 | MIT | build/test |
| [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react) | 5.2.0 | MIT | build/test |
| [tailwindcss](https://github.com/tailwindlabs/tailwindcss) | 4.3.5 | MIT | build/test |
| [typescript](https://github.com/microsoft/TypeScript) | 5.9.3 | Apache-2.0 | build/test |
| [vite](https://github.com/vitejs/vite) | 7.3.8 | MIT | build/test |
| [vitest](https://github.com/vitest-dev/vitest) | 4.1.12 | MIT | build/test |

## Runtime and notices

- [PostgreSQL](https://www.postgresql.org/about/licence/) 17-alpine reported 17.12, database service, PostgreSQL License. Preserve copyright, permission and disclaimers.
- [Redis](https://redis.io/legal/licenses/) 7-alpine reported 7.4.12, broker, throttling and leases. Redis 7.4 uses RSALv2 or SSPLv1, source-available rather than OSI open source. Review hosting and service restrictions before distribution. The MIT Python client is separate. Development tags float. The deployment pins below still require license and security review.
- [Git](https://github.com/git/git/blob/master/COPYING) 2.56.1 CLI, GPLv2. Preserve notices and meet corresponding-source obligations when shipping binaries. [Python](https://docs.python.org/3/license.html) 3.12 runtime and ast, PSF terms and bundled notices. [Node](https://github.com/nodejs/node/blob/main/LICENSE) 24 build runtime, MIT and bundled terms. [GitHub](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) is a hosted service governed by terms, not a redistributable dependency.
- MIT requires retaining copyright and permission notices. BSD requires notices, conditions and disclaimers in source and binary materials. Three-clause also forbids implied endorsement. Apache-2.0 requires the license, relevant attribution and NOTICE where present, plus change notices for modified files. Preserve Unlicense provenance. For OR expressions record the chosen grant.
- LGPL libraries or programs require the applicable notices and license when conveyed, corresponding library source or a compliant offer as applicable, and respect for replacement, relinking and debugging rights. Check psycopg-binary's native dependencies separately. For AGPL see the [ARTEX decision](OPEN_SOURCE_STRATEGY.md). Do not infer rights from process separation.
- This register indexes obligations, not the complete copyright texts. Before shipping, archive exact licenses and notices, selected grants, artifact hashes, source offers, advisory disposition and SBOM alongside the distribution. No rules, grammar sets, OSV feeds, lab images, models or AI weights are approved by this inventory.

## Later lab and UI candidates

Public repository metadata and default-branch licenses reviewed 2026-12-30. All four repositories were active and unarchived. These are observed versions, not approved pins. Before adoption check exact release rights, bundled dependencies, advisories and artifact integrity.

| Source | Observed release | Terms and possible use |
|---|---|---|
| [WebGoat](https://github.com/WebGoat/WebGoat) | v2026.5 | [GPL-2.0-or-later](https://github.com/WebGoat/WebGoat/blob/main/LICENSE.txt) per file despite ambiguous API classification. Preserve license, notices and satisfy corresponding source obligations if distributed. Separate disposable, network-restricted lab only |
| [shadcn/ui](https://github.com/shadcn-ui/ui) | shadcn@4.24.1 | [MIT](https://github.com/shadcn-ui/ui/blob/main/LICENSE.md). Preserve notices in copied UI components. Review generated source and registry inputs |
| [React Flow](https://github.com/xyflow/xyflow) | [@xyflow/react 13.1.0](https://registry.npmjs.org/@xyflow%2freact/13.1.0) via npm, as upstream latest release was for Vue | [MIT](https://github.com/xyflow/xyflow/blob/main/LICENSE). Preserve notices. Limit graph size and escape repository labels |
| [Recharts](https://github.com/recharts/recharts) | v3.11.3 | [MIT](https://github.com/recharts/recharts/blob/main/LICENSE). Preserve notices. Render only authorized aggregates and label missing data |

## Prompt 07 fixture artifacts

Linux amd64 only, checked 2026-12-30. Local file names below match the test harness. Hashes of downloaded bytes matched PyPI or GitHub release metadata. Pinned hashes are enforced in [contracts](../backend/app/scanners/contracts.py) and [lab setup](../backend/tests/test_scanner_lab.py). No binaries or third-party rules are committed.

| Input | Official source and license | SHA-256 |
|---|---|---|
| semgrep.whl | [Semgrep 1.190.0](https://pypi.org/pypi/semgrep/1.190.0/json), manylinux_2_34_x86_64 wheel, [LGPL-2.1](https://github.com/semgrep/semgrep/blob/v1.190.0/LICENSE). Extracted native engine and bundled libraries only | `6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb` |
| gitleaks.tar.gz | [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz), [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE) | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| osv-scanner | [OSV-Scanner 2.8.1](https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64), [Apache-2.0](https://github.com/google/osv-scanner/blob/v2.8.1/LICENSE) | `57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f` |
| ISRG_Root_X1.crt | Public [ISRG Root X1](https://letsencrypt.org/certificates/) PEM from the local Mozilla CA bundle. The native engine requires a nonempty trust store even offline. No private material | `22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1` |
| Docker base | [Debian bookworm-slim](https://hub.docker.com/_/debian), package-specific licenses in /usr/share/doc | `debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` |

The OSV release provenance bundle lists the same Linux digest. Its signature and builder identity were not independently verified. No signature or transitive dependency clearance is claimed for these artifacts. Keep images local. Before distribution review bundled library, base image and CA terms, preserve required copyright and license notices and satisfy source and relinking obligations. Refresh exact-release advisories, attestations and SBOM before operational adoption. Rules and [offline OSV data](https://github.com/google/osv-scanner/blob/v2.8.1/docs/offline-mode.md) used here are project-authored synthetic inputs. No registry rules or production feeds are approved.

## Prompt 09 import graph dependencies

Checked 2026-12-31 for CPython 3.12 on Linux x86-64. Exact versions and SHA-256 hashes are in [uv.lock](../backend/uv.lock). Downloaded wheel digests matched PyPI metadata. Reviewed the licenses inside the wheels. Preserve copyright, conditions and disclaimers when redistributing. No added runtime transitive packages.

| Release | Role and terms | Verification |
|---|---|---|
| [NetworkX 3.7](https://pypi.org/project/networkx/3.7/) | DiGraph and ancestors, BSD-3-Clause | Verified wheel provenance offline with pypi-attestations against [networkx/networkx](https://github.com/networkx/networkx) |
| [tree-sitter 0.27.0](https://pypi.org/project/tree-sitter/0.27.0/) | Python parser binding and runtime, MIT | Loaded both grammar wheels, no PyPI attestation available |
| [tree-sitter-javascript 0.25.0](https://github.com/tree-sitter/tree-sitter-javascript/tree/v0.25.0) | JS and JSX grammar, MIT | ABI 15, no PyPI attestation available |
| [tree-sitter-typescript 0.23.2](https://github.com/tree-sitter/tree-sitter-typescript/tree/v0.23.2) | TS and TSX grammars, MIT | ABI 14, no PyPI attestation available |

PyPI vulnerability metadata and the four upstream GitHub repository advisory lists returned no entries on review. OSV queries returned HTTP 403. Recheck OSV, upstream changes and native artifact provenance before operational use. The backend maintainer should review quarterly and on advisories, repeat malformed-input and graph regressions on pin changes and retain the prior compatible lock. Other platforms have not been tested.

## Prompt 10 comparison

Verified locally on 2026-12-31 with the existing Git 2.56.1 CLI and NetworkX 3.7 pin above. [Comparison design](OPEN_SOURCE_STRATEGY.md#prompt-10-change-impact) uses existing public interfaces. No new dependency, rule set or data feed.

## Prompt 11 review

2026-12-31. [Continuous evidence review](CONTINUOUS_REVIEW.md) reuses installed Celery, SQLAlchemy, Redis, cryptography, Git, NetworkX and existing report contracts. No new dependency, rule, advisory data or external service.

## Prompt 20 GitHub verification

2026-12-31. Reused the existing GitHub REST adapter and locked Python dependencies. Reviewed the [authenticated App](https://docs.github.com/en/rest/apps/apps?apiVersion=2026-03-10) and [App hook configuration and delivery summary](https://docs.github.com/en/rest/apps/webhooks?apiVersion=2026-03-10) contracts for the configured 2026-03-10 API. Mocked responses only. No new dependency or permission.

## Browser test tools

Reviewed 2026-12-31. The optional [browser group](../backend/pyproject.toml) pins [Playwright Python 1.62.0](https://pypi.org/project/playwright/1.62.0/) (Microsoft, Apache-2.0) with [pyee 13.0.1](https://pypi.org/project/pyee/13.0.1/) (MIT) and shared [greenlet 3.5.6](https://pypi.org/project/greenlet/3.5.6/) (MIT and PSF-2.0). The test used system Chromium 156.0.8078.79 on Debian. Browser binaries are provisioned separately. Keep the driver LICENSE, NOTICE and ThirdPartyNotices.txt and review [Chromium notices](https://chromium.googlesource.com/chromium/src/+/main/LICENSE) before any redistribution.

Locked wheel hashes for these three packages matched PyPI metadata. PyPI and GitHub advisory queries returned no entries for the specific versions checked. The environment blocked OSV queries with HTTP 403. This review does not cover all bundled components or establish release clearance. Recheck advisory data and browser security updates when refreshing the test environment.

## Deployment build inputs

On 2027-01-01, `docker buildx imagetools inspect` resolved the registry index digests recorded directly in the [backend](../backend/Dockerfile), [frontend](../frontend/Dockerfile) and [service template](../compose.production.yaml). The local PostgreSQL and Redis image digests matched those indexes.

- [Python 3.12 slim](https://hub.docker.com/_/python) and [uv 0.13.9](https://github.com/astral-sh/uv) match the Python and lock tooling used locally. uv is a build-only mount (MIT or Apache-2.0). The image installs Debian Git at build time.
- [Node 24 Alpine](https://hub.docker.com/_/node) matches the development major. [Unprivileged nginx](https://github.com/nginx/docker-nginx-unprivileged) stable Alpine reported nginx 1.30.6. Review the BSD-style nginx and container project terms and bundled Alpine packages before shipping.
- [PostgreSQL 17 Alpine](https://hub.docker.com/_/postgres) and [Redis 7 Alpine](https://hub.docker.com/_/redis) retain the existing database and broker families. No application dependencies changed.

Index pins identify content. They do not attest to publisher identity, current advisory disposition or license clearance. Review manifests, signatures, target platform, notices and package inventories before updating a pin. Rebuild and retest the release images after changes.

## HTTPS browser test tools

2027-01-02. Prompt 27 uses the existing Playwright, Chromium, cryptography and [Vite preview](https://vite.dev/config/preview-options) components. The Linux-only test also invokes the host's Mozilla NSS `certutil` against a temporary [Chromium NSS database](https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md). No binary is bundled. Debian's `libnss3-tools` copyright file identifies MPL-2.0 and component-specific notices. Review those before redistribution.

The test host had Debian 13 `libnss3-tools` and `libnss3` version `2:3.110-1+deb13u5`. The [Debian tracker for CVE-2026-149235](https://security-tracker.debian.org/tracker/CVE-2026-149235) lists that NSS source version as vulnerable. Applicability to this local certificate import was not established. Use a maintained, reviewed test image and recheck the distribution advisory before reuse. This observation concerns the test host. It does not establish the package inventory of any release image.
