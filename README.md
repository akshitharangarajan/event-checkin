# Event Check-In

Inter-college event registration, signed QR pass generation, volunteer check-in scanning, and admin roster management built with FastAPI and SQLite.

## Features

* **Participant Registration (`/`)**: Event selection, attendee registration (name, email, phone, college/organization, and participant ID), instant QR pass rendering, duplicate registration handling, capacity enforcement, and open/closed registration controls.
* **Volunteer Check-In (`/scan`)**: Role-protected check-in workflow supporting ticket token entry/scanning, duplicate check-in detection, and tamper/invalid token rejection.
* **Admin Dashboard (`/admin`)**: Create events, toggle registration open/closed status, delete events, view and search/filter attendee rosters, and export attendance records to CSV.

## Tech Stack

* **Backend**: FastAPI, Uvicorn
* **Database**: SQLite
* **Frontend**: Server-rendered HTML templates
* **Testing**: pytest

## Setup & Run Locally

1. **Clone the repository**
   ```bash
   git clone https://github.com/akshitharangarajan/event-checkin.git
   cd event-checkin
   ```

2. **Create and activate a virtual environment**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set environment variables**
   ```powershell
   $env:ADMIN_USER = "change-me-admin-user"
   $env:ADMIN_PASS = "change-me-admin-pass"
   $env:VOLUNTEER_USER = "change-me-volunteer-user"
   $env:VOLUNTEER_PASS = "change-me-volunteer-pass"
   $env:SESSION_SECRET = "change-me-to-a-long-random-secret"
   ```

5. **Start the server**
   ```powershell
   uvicorn app.main:app --reload
   ```
   Open `[http://127.0.0.1:8000/](http://127.0.0.1:8000/)` in your browser (`GET /health` returns `{"status":"ok"}`).

## Running Tests

```powershell
pytest
```

## Notes on Data & Secrets

* Local runtime data (`data/`), virtual environments (`.venv/`), and cache directories are excluded via `.gitignore`.
* Always supply non-default credentials and a strong `SESSION_SECRET` via environment variables before running or deploying for a real event.