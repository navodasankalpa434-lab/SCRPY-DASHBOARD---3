SCRAPY XITER | RESELLER PORTAL - Glory FF Pro panel

Files: app.py, requirements.txt, Procfile, README_DEPLOY.txt

Environment variables (set in your host, never in app.py or chat):
  FFGLORY_API_KEY   FFGlory account API key (required for Glory actions)
  ADMIN1_USER       first admin username    (default: SCRAPY XITER)
  ADMIN1_PASS       first admin password    (required)
  ADMIN2_USER       second admin username   (default: ShadowXcheatZz)
  ADMIN2_PASS       second admin password   (required)
Optional:
  DB_PATH           SQLite file location (default: portal.db next to app.py, or /tmp if that folder is read-only)
  FFGLORY_SHARED_KEY  x-api-key header value (default: the value from the original dashboard)
  ADMIN_RESET=1     one-time: force ADMIN1/ADMIN2 passwords back to the env values, then remove it

Roles
- Admin and reseller only. There are no customers and no registration.
- Admins create reseller accounts in Accounts & wallets.

What each role sees
- Reseller: Glory store (buy a group from their wallet), My groups (Glory, clan info, restart, stop), Wallet, My profile.
- Admin: everything above, plus Glory admin (credits, coupons, all groups), Glory prices (default prices and per-reseller prices),
  Accounts & wallets (add reseller, top up or deduct, set currency, change any password, change any username, delete reseller),
  Currencies, Backup & restore.

Account rules
- Every user can change their own password under My profile.
- Only admins can change another account's password or username.
- Resellers cannot see or change admin accounts.

Database
- This version uses its own database (portal.db). Accounts from the old dashboard are not migrated.
  Recreate them in Accounts & wallets, or restore a backup from this app.
- Backups include password hashes. Keep the file private.

Deploy
1. Set the environment variables above.
2. Deploy. Procfile: gunicorn app:app --workers 1 --threads 4 --timeout 45
   (one worker is required, because login sessions are kept in memory.)
3. Log in as an admin and change both admin passwords.
