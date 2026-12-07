# HUKUM DASHBOARD — BIG DADDY SYSTEM

Node.js 22 dashboard starter for managing **up to 100 registered official Discord bots**.

## Safety and operating limits
- Register up to 100 bot records system-wide, subject to account limits.
- Music/voice connection is designed for **one selected bot at a time**. It does not mass-join voice channels.
- Announcement delivery is a single, permission-checked message per action. No repeat/bulk spam loop.
- Use only official Discord bot accounts that you own or are authorized to manage. Never use user tokens/self-bots.
- Audio upload is stored locally; YouTube URL extraction and song-name search are not included. Playback supports uploaded audio files; FFmpeg/Opus support is installed as dependencies.

## Local setup
1. Install Node.js 22.
2. Copy `.env.example` to `.env`.
3. Generate secrets:
   - `APP_SECRET`: any random string with at least 32 characters.
   - `TOKEN_ENCRYPTION_KEY`: exactly 64 hexadecimal characters (32 random bytes).
4. Set `ADMIN_USER` and a strong `ADMIN_PASSWORD`.
5. Run `npm install`, then `npm start`.
6. Open `http://localhost:9000`.

The first admin is created automatically from environment variables. Do not commit `.env`.

## Render
Create a Node web service from this repository. Set the four secret environment variables shown in `.env.example`. Use a persistent disk mounted at `/opt/render/project/src/data` if you need SQLite data to survive deploys; otherwise use an external persistent database for production.

## Features
- Admin / Reseller / User roles
- Admin and reseller account creation with assigned bot limits
- Global capacity of 100 bot registrations
- Encrypted bot tokens (AES-256-GCM)
- One active login session per account
- Bot status display and authorized guild/channel discovery
- Bot presence text update
- Permission-checked single announcement
- Audio upload and voice playback for uploaded audio files (one selected bot at a time)

## Important production notes
This is a starter implementation, not a security audit. Put it behind HTTPS, use strong unique secrets, persistent storage, regular backups, and review Discord's Developer Terms and API rate limits. Bot tokens are highly sensitive.
