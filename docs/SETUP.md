# Inbox Switchboard: Outlook and IMAP setup

The quick start is in the [README](../README.md). This page has the full steps for Outlook and for Yahoo, iCloud, AOL and other IMAP mail.

## Outlook, Hotmail and Microsoft 365

Nothing to set up. Ask your assistant to "Connect my mailbox you@outlook.com" and approve on Microsoft's screen.

- The sign-in uses the Inbox Switchboard app registered with Microsoft. Its ID is built in and is not a secret: it only names the app on Microsoft's sign-in page. There is no client secret, each sign-in is protected with PKCE, and your mail and sign-ins still go only between your computer and Microsoft.
- Inbox Switchboard asks for `Mail.ReadWrite`, `Mail.Send`, `User.Read` and `offline_access`. `Mail.ReadWrite` would allow deleting mail, but Inbox Switchboard never calls Microsoft's delete endpoints: trash moves mail to Deleted Items.
- Microsoft marks the app **unverified** on that screen until its publisher verification is complete. Personal Outlook.com and Hotmail accounts can approve it. A company Microsoft 365 may block unverified apps until your IT admin approves it, or you can use your own app (below).
- If your Microsoft account signs in with a non-Microsoft address (such as Gmail), its Outlook mailbox has a separate address, shown at the top left of [outlook.live.com](https://outlook.live.com/). Connect it under that address. Mail you send goes out from the account's main address.

**Prefer your own Microsoft app?** Register one in the [Microsoft Entra admin center](https://entra.microsoft.com/) → **App registrations** → **New registration** (account types: any organizational directory and personal Microsoft accounts, or your directory only; redirect URI platform **Public client/native (mobile & desktop)** with `http://localhost`), then run:

```bash
npx -y inbox-switchboard setup-microsoft <Application (client) ID>
# single-organization app: add  --tenant <Directory (tenant) ID>
# back to the built-in app:      setup-microsoft --reset
```

Outlook mailboxes connected through one app must be reconnected after switching to another.

## Yahoo, iCloud, AOL and other IMAP mail

These connect with an **app password**: a separate password your provider generates for one app, which you can cancel at any time without changing your real password.

1. Create an app password at your provider:

| Provider | Where |
|---|---|
| Yahoo | Account info → Account security → Generate app password |
| AOL | Account info → Account security → Generate app password |
| iCloud | [account.apple.com](https://account.apple.com/) → Sign-In and Security → App-Specific Passwords |
| Fastmail | Settings → Privacy & Security → Manage app passwords and access |
| Zoho | Turn on IMAP in Mail settings, then Zoho Accounts → Security → App passwords |
| GMX | Turn on POP3/IMAP in Settings, then create an app password |

2. In your terminal, run:

```bash
npx -y inbox-switchboard add-imap you@yahoo.com
```

It fills in the server names, asks for the app password **without showing it on screen**, checks that both reading (IMAP) and sending (SMTP) work, and only then stores it in your password vault. You should see:

```
IMAP sign-in works (imap.mail.yahoo.com).
SMTP sign-in works (smtp.mail.yahoo.com).
Stored you@yahoo.com in macOS Keychain.
```

**Any other provider** (your web host, a cPanel mailbox, a company mail server): ask the provider for the IMAP and SMTP server names and give them like this. Ports default to 993 (IMAP) and 465 (SMTP); add `:587` for servers that use STARTTLS.

```bash
npx -y inbox-switchboard add-imap you@yourdomain.com --imap mail.yourdomain.com:993 --smtp mail.yourdomain.com:465
```

Add `--user name` if your login name is not your email address. Both connections are always encrypted; the command refuses a server that would send the password in the clear.

### How IMAP mailboxes differ from Gmail

- Searches cover one folder at a time: the inbox, unless the assistant adds `in:sent`, `in:archive` or another folder name.
- There are folders instead of labels. `apply_labels` moves mail into one folder; `archive_mail` moves it to Archive (created if missing).
- Mail sent through Inbox Switchboard is copied into your Sent folder, as other mail apps do.
- Microsoft ended password sign-in for Outlook.com, so Outlook addresses always use the Microsoft sign-in above, never IMAP.
