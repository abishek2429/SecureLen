import secrets

auth = "/api/v1/auth"


async def account(client):
    data = {
        "email": secrets.token_hex(6) + "@example.org",
        "password": secrets.token_urlsafe(24),
    }
    response = await client.post(
        auth + "/register", json={**data, "display_name": "Test"}
    )
    assert response.status_code == 201, response.text
    assert set(response.json()) == {"id", "email", "display_name", "created_at"}
    login = await client.post(auth + "/login", json=data)
    assert login.status_code == 200, login.text
    assert "httponly" in login.headers["set-cookie"].lower()
    assert "samesite=strict" in login.headers["set-cookie"].lower()
    client.headers["Authorization"] = "Bearer " + login.json()["access_token"]
    return data


def seed_current_receipt(monkeypatch, db, repo, branch, scan, commit, files):
    """Model a published synthetic baseline in lifecycle-only tests."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.assessments import evidence, receipts
    from app.config import Settings
    from app.models import GitHubIdentity

    key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    monkeypatch.setenv("ASSESSMENT_PUBLIC_KEY", key.hex())
    monkeypatch.setenv("ASSESSMENT_POLICY_DIGEST", "a" * 64)
    owner_id = repo.project.owner_id
    identity = GitHubIdentity(
        user_id=owner_id, github_id=repo.github_repository_id, credentials=b""
    )
    db.add(identity)
    db.flush()
    repo.github_identity_id = identity.id
    repo.installation_id = 123
    branch.baseline_scan_id = scan.id
    scan.coverage_details = {
        **scan.coverage_details,
        "sha": commit.sha,
        "snapshot": "a" * 64,
        "signer": evidence.signer(Settings()),
        "policy": "a" * 64,
        "packet_digest": "e" * 64,
        "connection": repo.connected_at.isoformat(),
        "installation": repo.installation_id,
        "owner": str(owner_id),
    }
    manifest = {f.path: f.content_hash for f in files}
    detectors = {"semgrep": [receipts.digest("sql-injection")]}
    scan.coverage_details = {
        **scan.coverage_details,
        "receipt": {
            "digest": receipts.binding(scan, manifest, detectors, []),
            "detectors": detectors,
        },
    }
