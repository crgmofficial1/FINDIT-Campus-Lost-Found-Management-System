# FINDIT-Campus-Lost-Found-Management-System
FINDIT is a web-based system designed to help students and school staff report, search, and recover lost belongings within the campus. It allows users to upload item descriptions and photos, submit claim requests, and track lost or found items, making the process faster, easier, and more organized.

## Run the application

1. Install the dependency with `python -m pip install -r requirements.txt`.
2. Configure the initial administrator privately before starting Streamlit. For local development, set `FINDIT_BOOTSTRAP_ADMIN_USERNAME` and `FINDIT_BOOTSTRAP_ADMIN_PASSWORD` in the environment. For Streamlit, add these values to `.streamlit/secrets.toml` (do not commit that file):

   ```toml
   [auth]
   bootstrap_admin_username = "your-admin-username"
   bootstrap_admin_password = "use-a-long-unique-password"
   ```

3. Start the application with `streamlit run FINDIT.py`.
4. Keep `NEMSU.jpg` beside `FINDIT.py`. Reports, claims, accounts, and sessions use the existing `findit.db` SQLite database. Use persistent storage for this database when deploying; ephemeral hosting filesystems do not preserve SQLite data across restarts.

Students can sign up with a unique Student ID and log in after an administrator approves their account. The **Browse & Claim Items** page lists lost and found reports and allows claims only on eligible found items. Claims and pending student registrations are reviewed in the authenticated Management Center. Passwords are Argon2-hashed, and database-backed login sessions expire after eight hours. Administrators can authorize additional administrator accounts from the Management Center. Its Administrator Activity section shows each admin's separate `ADMIN` title and editable display name, records database-backed session heartbeats every 15 seconds, and marks a session offline when its heartbeat is over 60 seconds old, revoked, or expired.
