# Security

Inbox Switchboard runs on your own computer with your own Google OAuth client and app passwords you create yourself. Outlook uses the Inbox Switchboard Microsoft app, whose ID is public by design (a desktop app has no client secret; sign-ins use PKCE), or your own app if you prefer. This repository contains no secrets and never will.

## Reporting a problem

If you find a security issue, please do not open a public issue. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository. I will reply as soon as I can.

## If you think your credentials leaked

1. Gmail: remove the app's access at https://myaccount.google.com/permissions for each mailbox, and in Google Cloud Console open Google Auth Platform → Clients and delete the client (or reset its secret).
2. Outlook: remove the app at https://account.live.com/consent/Manage (personal accounts) or https://myapps.microsoft.com (work accounts). If you registered your own app, you can also delete it in the Microsoft Entra admin center.
3. IMAP (Yahoo, iCloud, AOL and others): delete the app password at your provider. That cuts access immediately and does not change your real password.
4. Run `npx -y inbox-switchboard forget` to clear the password vault, then set up again.
