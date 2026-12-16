# Mono Login

A small Arabic, monochrome account-registration/login demo with a mandatory, server-enforced consent gate. Users are told that their username and account/login timestamps are visible to the site administrator. Passwords are stored as scrypt hashes; plaintext passwords are never logged or displayed to the administrator.

## Requirements
- Node.js 20 or newer
- No third-party npm dependencies

## Run locally

```bash
npm test
ADMIN_PASSWORD='choose-a-long-unique-admin-password' SESSION_SECRET="$(node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\")" npm start
```

Open http://localhost:3000.

## Production notes
- Set `NODE_ENV=production`, `ADMIN_PASSWORD`, and a randomly generated `SESSION_SECRET` (at least 32 random bytes encoded as hex).
- Put the app behind HTTPS and set `COOKIE_SECURE=true`.
- Use a persistent writable disk for `data/users.json`; back it up securely.
- The built-in in-memory sessions and rate limiter are suitable only for a small demo. For a public production service, use a maintained session store, persistent rate limiting, HTTPS reverse proxy, monitoring, and a database with backups.
- The admin panel lists usernames, account/login timestamps, and the recorded consent timestamp/version. It never exposes password hashes or plaintext passwords.
- The consent screen is shown before the login/register form. Both `/api/register` and `/api/login` reject requests unless the user explicitly accepts the current consent version.
- The site stores this data on its own server for the administrator; it does not send passwords or credentials to Telegram or any third party.
- Registration is open in this demo. Add an invitation or email-verification policy before exposing it publicly.
