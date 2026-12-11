from fastapi.testclient import TestClient
import pytest

import app.db as db_module
import app.main as main_module
from app.db import init_db
from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db = tmp_path / "test_events.db"
    monkeypatch.setattr(db_module, "DB_PATH", test_db)
    monkeypatch.setattr(main_module, "ADMIN_USER", "test_admin")
    monkeypatch.setattr(main_module, "ADMIN_PASS", "admin_secret_123")
    monkeypatch.setattr(main_module, "VOLUNTEER_USER", "test_vol")
    monkeypatch.setattr(main_module, "VOLUNTEER_PASS", "vol_secret_123")
    monkeypatch.setattr(main_module, "SESSION_SECRET", b"test_session_secret_key")
    init_db()

    with TestClient(app) as c:
        yield c


def login_as(client: TestClient, username: str, password: str) -> None:
    res = client.post("/login", json={"username": username, "password": password})
    assert res.status_code == 200


def test_role_permissions_and_admin_actions(client: TestClient):
    # Unauthenticated staff endpoints rejected
    assert client.get("/events/1/registrations").status_code == 401
    assert client.post("/checkin", json={"ticket_token": "fake.token"}).status_code == 401

    # Volunteer can access /scan, redirected from /admin, and blocked from admin APIs
    login_as(client, "test_vol", "vol_secret_123")
    assert client.get("/scan").status_code == 200
    admin_resp = client.get("/admin", follow_redirects=False)
    assert admin_resp.status_code == 303
    assert admin_resp.headers["location"].startswith("/login")
    assert client.post("/events", json={"title": "Hackathon", "capacity": 10}).status_code == 403

    # Admin can create, toggle registration, and delete events
    login_as(client, "test_admin", "admin_secret_123")
    created = client.post("/events", json={"title": "Symposium", "capacity": 20})
    assert created.status_code == 201
    event_id = created.json()["id"]

    toggled = client.post(f"/events/{event_id}/toggle-registration")
    assert toggled.status_code == 200
    assert toggled.json()["is_open"] is False

    # Reopen and verify delete works
    client.post(f"/events/{event_id}/toggle-registration")
    deleted = client.delete(f"/events/{event_id}")
    assert deleted.status_code == 200
    assert client.get(f"/events/{event_id}/registrations").status_code == 404


def test_duplicate_email_returns_existing_pass_without_extra_seat(client: TestClient):
    login_as(client, "test_admin", "admin_secret_123")
    ev_id = client.post("/events", json={"title": "Workshop", "capacity": 2}).json()["id"]
    client.get("/logout")

    payload = {
        "full_name": "Aarav Nair",
        "email": "aarav@example.com",
        "phone": "9876543210",
        "college": "Host College",
        "reg_no": "24BCE1001",
    }
    first = client.post(f"/events/{ev_id}/register", json=payload)
    assert first.status_code == 201
    first_data = first.json()

    # Same email again should return same pass and not consume a second seat
    second = client.post(f"/events/{ev_id}/register", json=payload)
    assert second.status_code == 201
    assert second.json()["ticket_token"] == first_data["ticket_token"]

    events_list = client.get("/events").json()
    match = next(e for e in events_list if e["id"] == ev_id)
    assert match["registered_count"] == 1


def test_capacity_limit_and_closed_registration(client: TestClient):
    login_as(client, "test_admin", "admin_secret_123")
    ev_id = client.post("/events", json={"title": "Panel", "capacity": 1}).json()["id"]
    client.get("/logout")

    r1 = client.post(
        f"/events/{ev_id}/register",
        json={
            "full_name": "Person One",
            "email": "one@example.com",
            "phone": "9000000001",
            "college": "College A",
            "reg_no": "CA01",
        },
    )
    assert r1.status_code == 201

    r2 = client.post(
        f"/events/{ev_id}/register",
        json={
            "full_name": "Person Two",
            "email": "two@example.com",
            "phone": "9000000002",
            "college": "College B",
            "reg_no": "CB02",
        },
    )
    assert r2.status_code == 409
    assert "capacity" in r2.json()["detail"].lower()

    # Test closing registration on a fresh event
    login_as(client, "test_admin", "admin_secret_123")
    ev2_id = client.post("/events", json={"title": "Closed Event", "capacity": 50}).json()["id"]
    client.post(f"/events/{ev2_id}/toggle-registration")
    client.get("/logout")

    blocked = client.post(
        f"/events/{ev2_id}/register",
        json={
            "full_name": "Late Entry",
            "email": "late@example.com",
            "phone": "9000000003",
            "college": "College C",
            "reg_no": "CC03",
        },
    )
    assert blocked.status_code == 409
    assert "closed" in blocked.json()["detail"].lower()


def test_tampered_qr_rejected_and_valid_checkin_once(client: TestClient):
    login_as(client, "test_admin", "admin_secret_123")
    ev_id = client.post("/events", json={"title": "Demo Day", "capacity": 10}).json()["id"]
    client.get("/logout")

    reg = client.post(
        f"/events/{ev_id}/register",
        json={
            "full_name": "Diya Menon",
            "email": "diya@example.com",
            "phone": "9000000004",
            "college": "External Tech",
            "reg_no": "ET404",
        },
    ).json()
    valid_token = reg["ticket_token"]
    tampered_token = valid_token[:-1] + ("A" if valid_token[-1] != "A" else "B")

    # Tampered QR must be rejected on both QR image and check-in
    assert client.get(f"/tickets/{tampered_token}/qr.png").status_code == 400

    login_as(client, "test_vol", "vol_secret_123")
    bad_checkin = client.post("/checkin", json={"ticket_token": tampered_token})
    assert bad_checkin.status_code == 400

    first_checkin = client.post("/checkin", json={"ticket_token": valid_token})
    assert first_checkin.status_code == 200
    assert first_checkin.json()["status"] == "checked_in"

    second_checkin = client.post("/checkin", json={"ticket_token": valid_token})
    assert second_checkin.status_code == 200
    assert second_checkin.json()["status"] == "already_checked_in"