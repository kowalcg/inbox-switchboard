# Security

Inbox Switchboard runs on your own computer with your own Google OAuth client. This repository contains no credentials and never will.

## Reporting a problem

If you find a security issue, please do not open a public issue. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository. I will reply as soon as I can.

## If you think your credentials leaked

1. Remove the app's access at https://myaccount.google.com/permissions for each mailbox.
2. In Google Cloud Console, open Google Auth Platform → Clients and delete the client (or reset its secret).
3. Run `npx -y github:kowalcg/inbox-switchboard forget` to clear the password vault, then set up again with a new key.
