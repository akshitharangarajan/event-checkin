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
   git clone [https://github.com/akshitharangarajan/event-checkin.git](https://github.com/akshitharangarajan/event-checkin.git)
   cd event-checkin