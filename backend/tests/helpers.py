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
