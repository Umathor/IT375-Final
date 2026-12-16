# IT375 Track B: Insecure Baseline (SecureNotes)

## Run it

1. Install Python 3.10 or newer.
2. Copy .env.example and rename to .env:
   Set a secret and default passwords for the example user accounts in the .env
3. In this folder, run:
   ```
   pip install -r requirements.txt
   python app.py
   ```
4. Open http://127.0.0.1:5000

The database (`securenotes.db`) is created automatically on first run.

## Test accounts (made up)

| Username | Password   | Role  |
|----------|------------|-------|
| admin    | admin123   | admin |
| alice    | password1  | user  |

## What the app does

- Register and log in
- Add and view your own notes
- Search note titles
- Admin page listing all users

