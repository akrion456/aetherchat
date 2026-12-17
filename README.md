# AetherChat

AetherChat is a small Express and Socket.IO chat app.

## Run on Render

1. Deploy the repository as a **Node** web service.
2. Create a Render Postgres database.
3. In the web service's **Environment** settings, add `DATABASE_URL` using the database's **Internal Database URL**. Keep the web service and database in the same Render region.
4. Use `npm install` as the build command and `npm start` as the start command.
5. Redeploy. The server creates the account and session tables automatically.

The app supports username and password registration and login. Usernames are 3–24 lowercase letters, numbers, or underscores. Passwords must be at least 12 characters. Passwords are stored as bcrypt hashes; the browser receives an HttpOnly session cookie. Email is not collected, so password recovery is not available yet.

The account database stores accounts and login sessions. Friend lists, pending requests, and direct messages are still held in server memory and can reset when the service restarts.

Render's free Postgres databases expire after 30 days. Use a paid database plan for accounts that need to persist longer.
