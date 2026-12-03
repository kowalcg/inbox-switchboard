<h1 align="center">Inbox Switchboard</h1>

<p align="center"><b>Connect every inbox to your AI, not just one. Gmail, Outlook, Yahoo, iCloud and more, side by side.</b></p>

<p align="center">
  <a href="https://www.gregkowalczyk.com/tools/inbox-switchboard/#video"><b>Explainer video</b></a> ·
  <a href="https://www.gregkowalczyk.com/tools/inbox-switchboard/">Setup guide with pictures</a> ·
  <a href="https://www.gregkowalczyk.com/tools/inbox-switchboard/#step-1">Step-by-step walkthrough</a> ·
  <a href="#setup-about-15-minutes-once">Quick start</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/inbox-switchboard"><img alt="npm inbox-switchboard" src="https://img.shields.io/npm/v/inbox-switchboard?color=cb3837&label=npm"></a>
  <a href="https://registry.modelcontextprotocol.io/v0/servers?search=inbox-switchboard"><img alt="Official MCP Registry io.github.kowalcg/inbox-switchboard" src="https://img.shields.io/badge/MCP_Registry-io.github.kowalcg%2Finbox--switchboard-12171d"></a>
  <img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-f06000">
  <img alt="Node 18+" src="https://img.shields.io/badge/node-18%2B-12171d">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-12171d">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-server-12171d">
</p>

<p align="center">
  <a href="https://www.gregkowalczyk.com/tools/inbox-switchboard/#video">
    <img src="docs/explainer-poster.jpg" alt="Watch the two-minute explainer video" width="820">
  </a>
  <br>
  <a href="https://www.gregkowalczyk.com/tools/inbox-switchboard/#video"><b>▶ Watch the two-minute explainer</b></a>
</p>

Most AI assistants let you connect a single inbox. If you run a business you probably have several: your own, support@, billing@, a personal Gmail, an old Hotmail, a Yahoo address the family still uses. Inbox Switchboard is a small MCP server that puts any number of them behind one connection, whoever hosts them. Claude (or any MCP client) can search, read, file, draft and send from each, and always knows which mailbox it is working in.

- One server, unlimited mailboxes, mixed providers:

  | Provider | How it connects |
  |---|---|
  | Gmail and Google Workspace | Google sign-in (your own Google key) |
  | Outlook.com, Hotmail, Live, Microsoft 365 | Microsoft sign-in, nothing to set up |
  | Yahoo, AOL, iCloud, Fastmail, Zoho, GMX | IMAP + SMTP with an app password, servers filled in for you |
  | Any other provider (your web host, cPanel mail…) | IMAP + SMTP with the server names your provider gives you |

- 28 tools, the same for every provider: search one mailbox or all of them at once, read threads, send and save attachments, labels or folders, move, archive, spam, trash and restore, drafts you can edit, replies, forwards, top senders and one-click unsubscribe ([what each one does](#the-28-tools))
- Your mail stays between your computer and your mail provider. There is no middleman server and nobody else's keys are involved
- Zero dependencies: one JavaScript file, needs only Node 18+
- Never deletes mail permanently: "trash" moves mail to Trash or Deleted Items, where you can get it back
- Optional drafts-only mode, so nothing is ever sent without you pressing Send yourself

## How it works

<p align="center"><img src="docs/how-it-works.png" alt="Your inboxes connect to Inbox Switchboard on your computer, which connects to your AI assistant" width="820"></p>

For Gmail you create your own free Google "app" (an OAuth client) once; Outlook needs no setup. Each mailbox then signs in through the provider's normal consent screen. For Yahoo, iCloud and other IMAP providers you create an app password at the provider and type it into your own terminal. Keys, sign-ins and passwords are kept in your computer's password vault (Keychain on a Mac), never in a plain file and never in the chat.

You only set up the providers you use. Someone with just a Yahoo and an iCloud address skips the Google and Microsoft steps entirely.

## Setup (about 15 minutes, once)

Steps 1 and 2 are for Gmail. If you have no Gmail or Google Workspace mailbox, skip to [Outlook](#outlook-hotmail-and-microsoft-365) or [Yahoo, iCloud and other IMAP mail](#yahoo-icloud-aol-and-other-imap-mail), then come back for step 3.

### 1. Create your Google key

**The easy way: let your AI do the clicking.** If you use [Claude in Chrome](https://claude.com/chrome) or another browser agent, paste this:

```
Walk me through creating a Google OAuth client for a tool called Inbox Switchboard.
Work in my browser, one step at a time, and tell me what you are about to click before you click it.
1. Open console.cloud.google.com and create a new project named "Inbox Switchboard".
2. In APIs & Services > Library, enable the Gmail API for that project.
3. Open Google Auth Platform and click Get started. App name "Inbox Switchboard", my email for
   support and contact. For Audience choose Internal if all my mailboxes are in one Google
   Workspace; otherwise choose External.
4. If you chose External: on the Audience page, click Publish app so the status is "In production".
5. On the Clients page, create a client with application type "Desktop app", then download its JSON.
Stop and let me handle any sign-in, password or billing screen myself. Do not change anything else
in my Google account. The downloaded JSON file is a secret: do not open it, read it, or show its
contents, and never ask me to paste it into this chat. When it has downloaded, just tell me to run
"npx -y inbox-switchboard setup" in my own terminal.
```

**The manual way:**

1. Go to [console.cloud.google.com](https://console.cloud.google.com/) and create a new project (any name).
2. Open **APIs & Services → Library**, find **Gmail API**, click **Enable**.
3. Open **Google Auth Platform** and click **Get started**. Enter an app name and your email.
   - If every mailbox is in the same Google Workspace, choose **Internal**. Done.
   - Otherwise choose **External**. When the wizard finishes, open **Audience** and click **Publish app** so the status reads "In production". You do not need Google's verification for your own use; you will see an "unverified app" notice when signing in (click **Advanced → Go to app**).
   - Do not leave an External app in "Testing": Google then expires every sign-in after 7 days.
4. Open **Clients → Create client**. Application type: **Desktop app**. Create it, then **Download JSON**.

Google renames these screens from time to time. The names above were checked in December 2026.

### 2. Lock the key in your password vault

Open a terminal (Terminal on a Mac, PowerShell on Windows) and run:

```bash
npx -y inbox-switchboard setup
```

It finds the `client_secret…json` file in your Downloads folder, stores the key in your computer's password vault, and deletes the download. You should see:

```
Stored your Google key in macOS Keychain.
Deleted the downloaded file: …/Downloads/client_secret_….json
```

**Three rules that keep the key safe**

1. **Never paste the key into a chat**, including your AI assistant. You run the command; the assistant never sees the key.
2. **Never email it or leave it in a shared or synced folder.** After setup there is no file left to leak.
3. **If it ever gets out, cancel it.** Delete the client in Google Cloud Console and run `setup` again with a new one.

Other commands: `… status` shows where things are stored and which mailboxes are connected. `… forget` removes the key and every sign-in from this computer.

### 3. Install

**Claude Code:**

```
/plugin marketplace add kowalcg/inbox-switchboard
/plugin install inbox-switchboard@inbox-switchboard
```

**Claude Desktop, Cursor, or any other MCP client:** add this to the client's MCP config (Claude Desktop: Settings → Developer → Edit Config) and restart it. It needs [Node.js](https://nodejs.org/) 18 or newer.

```json
{
  "mcpServers": {
    "inbox-switchboard": {
      "command": "npx",
      "args": ["-y", "inbox-switchboard"]
    }
  }
}
```

One-click install:

[![Add to Cursor](https://img.shields.io/badge/Add_to_Cursor-111111?style=for-the-badge)](cursor://anysphere.cursor-deeplink/mcp/install?name=inbox-switchboard&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsImluYm94LXN3aXRjaGJvYXJkIl19)  [![Add to VS Code](https://img.shields.io/badge/Add_to_VS_Code-0078d4?style=for-the-badge)](https://insiders.vscode.dev/redirect/mcp/install?name=inbox-switchboard&config=%7B%22name%22%3A%22inbox-switchboard%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22inbox-switchboard%22%5D%7D)

The older form `npx -y github:kowalcg/inbox-switchboard` still works if you would rather install from GitHub.

Prefer a fixed copy you control? Download [`server.mjs`](plugins/inbox-switchboard/server.mjs) and use `"command": "node", "args": ["/full/path/to/server.mjs"]` instead.

### 4. Connect your mailboxes

Ask your assistant:

> Connect my mailbox you@yourcompany.com

For Gmail and Outlook it gives you a sign-in link. Open it, pick that account, approve. For Yahoo, iCloud and other IMAP mail it tells you the one command to run in your terminal (below). Repeat for each mailbox. Then try:

> List my mailboxes, then show me unread mail from this week in each one.

Inbox Switchboard works out who hosts an address from its domain and, for your own domain, from its mail (MX) records. If it cannot tell (for example when a filtering service such as Mimecast or Proofpoint receives your mail first), the assistant asks you whether the mailbox is Google, Microsoft or IMAP.

### Outlook, Hotmail and Microsoft 365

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

### Yahoo, iCloud, AOL and other IMAP mail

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

**How IMAP mailboxes differ from Gmail**

- Searches cover one folder at a time: the inbox, unless the assistant adds `in:sent`, `in:archive` or another folder name.
- There are folders instead of labels. `apply_labels` moves mail into one folder; `archive_mail` moves it to Archive (created if missing).
- Mail sent through Inbox Switchboard is copied into your Sent folder, as other mail apps do.
- Microsoft ended password sign-in for Outlook.com, so Outlook addresses always use the Microsoft sign-in above, never IMAP.

## What it does

Inbox Switchboard gives your AI assistant 28 actions ("tools") it can use in any mailbox you have connected. You never call them yourself. You ask in plain words, and the assistant picks the right tools and the right mailbox.

**What that lets you do**

- **One search across every inbox.** "Check all my mailboxes for anything from our accountant this month."
- **Clear a shared inbox.** "Draft replies to the five oldest unanswered emails in support@." You review the drafts and send.
- **Chase paperwork.** "Find last week's invoices in billing@, save the PDFs to my Invoices folder and list who has not paid."
- **Send the file.** "Reply to Sam with the quote PDF from my outbox folder attached."
- **Tidy up.** "Who sends me the most mail? Unsubscribe from the newsletters I never read, archive the rest and label the receipts."
- **Undo.** "I binned the wrong one: put it back in the inbox."
- **Reply from the right address.** A customer email to support@ is answered from support@, not from your personal account.
- **Daily brief.** "Give me the three things that need me today across all inboxes."

Every tool except `list_mailboxes`, `authorize_mailbox` and `search_all_mail` takes an `account` (the mailbox address), so the assistant always states which inbox it is acting in. The tools are the same for every provider; where Outlook or IMAP mail works differently from Gmail, the table says so.

### The 28 tools

**Mailboxes (3)**

| Tool | What it does | Example request |
|---|---|---|
| `list_mailboxes` | Lists every mailbox that is connected, and whether each is Gmail, Outlook or IMAP. The assistant calls this first. | "Which inboxes can you see?" |
| `authorize_mailbox` | Connects a new mailbox, or reconnects one whose access expired. Returns a Google or Microsoft sign-in link, or for IMAP mail the command to run in your terminal. | "Connect my mailbox billing@mycompany.com" |
| `remove_mailbox` | Disconnects a mailbox by deleting its saved sign-in or password from your computer. | "Disconnect my personal Gmail" |

**Find and read (7)**

| Tool | What it does | Example request |
|---|---|---|
| `search_mail` | Searches one mailbox. The same search language works everywhere (`from:`, `to:`, `subject:`, `is:unread`, `is:starred`, `has:attachment`, `newer_than:7d`, `after:2026/11/01`, `in:sent`). Gmail and Outlook search all folders; IMAP searches the inbox unless given `in:`. Gmail-only terms (`-word`, `OR`, `category:`, `larger:`) are refused on Outlook and IMAP rather than ignored, so a search never quietly matches more mail. Up to 100 results a page. | "Anything from Amy in the last week?" |
| `search_all_mail` | Searches every connected mailbox at once with the same words and returns one list, newest first, each result marked with its mailbox. | "Anything from our accountant this month, in any inbox?" |
| `get_message` | Opens one email: sender, subject, body and the list of attachments. | "Open the latest one" |
| `get_thread` | Reads a whole conversation, every message in order. | "Summarise this thread" |
| `get_attachment` | Fetches one attachment from an email. | "What does the attached quote say?" |
| `save_attachment` | Saves an email's attachments as files on your computer, in your saved-attachments folder (see [Files](#sending-and-saving-files)), optionally in a subfolder. Never overwrites a file, and the file contents do not pass through the chat. | "Save the invoice PDF to Invoices/2026-12" |

**Labels and folders (3)**

| Tool | What it does | Example request |
|---|---|---|
| `list_labels` | Lists the labels (Gmail) or folders (Outlook, IMAP) in a mailbox. | "What labels do I have in support@?" |
| `create_label` | Creates a new label or folder. | "Make a label called Receipts 2026" |
| `apply_labels` | Gmail: adds or removes labels on one or many emails. Outlook and IMAP: moves them into one folder. | "Label these five as Receipts 2026" |

**Organise (6)**

| Tool | What it does | Example request |
|---|---|---|
| `mark_read` | Marks emails read or unread. | "Mark the newsletters as read" |
| `star_mail` | Stars or unstars emails (flags them in Outlook and IMAP). | "Star anything from the bank" |
| `archive_mail` | Removes emails from the inbox but keeps them (Gmail: All Mail; Outlook and IMAP: the Archive folder). | "Archive everything older than a month" |
| `move_mail` | Moves emails to any folder (Outlook, IMAP) or label (Gmail), including back to the inbox. Undoes trash, archive and spam. | "Put that one back in the inbox" |
| `mark_spam` | Sends emails to Spam or Junk, or rescues them from it. | "That one is spam" |
| `trash_mail` | Moves emails to Trash (Deleted Items in Outlook). Nothing is deleted for good. | "Bin these three" |

**Clean up (2)**

| Tool | What it does | Example request |
|---|---|---|
| `top_senders` | Counts who sends the most mail to a mailbox (default: inbox, last 30 days), with unread counts and which ones are newsletters. | "Who fills up support@?" |
| `unsubscribe` | Unsubscribes from a mailing list with the unsubscribe option built into its emails: one click where the sender supports it, otherwise an unsubscribe email (left as a draft unless you say send). Only for newsletters you signed up for; for spam use `mark_spam`, because unsubscribing tells a spammer your address works. | "Unsubscribe me from the Acme newsletter" |

**Write (4)**

| Tool | What it does | Example request |
|---|---|---|
| `draft_mail` | Writes a new email and leaves it in Drafts. Plain text or HTML, with CC and BCC. | "Draft a note to Sam about Friday" |
| `reply_draft` | Writes a reply inside the existing conversation and leaves it in Drafts. Reply or reply-all. | "Draft a reply saying yes" |
| `update_draft` | Changes a draft: recipients, subject or wording, and adds files. Keeps the conversation and the files already attached. | "Make that draft shorter and add the price list" |
| `delete_draft` | Discards a draft by moving it to Trash. Refuses anything that is not a draft. | "Bin that draft" |

`draft_mail`, `send_mail`, `reply_draft`, `reply_mail` and `update_draft` can attach files from your outbox folder (see [Files](#sending-and-saving-files)).

**Send (4)**

| Tool | What it does | Example request |
|---|---|---|
| `send_mail` | Sends a new email from the mailbox you name. | "Send it from billing@" |
| `reply_mail` | Sends a reply in the existing conversation. | "Reply that we ship Monday" |
| `send_draft` | Sends a draft that is already in the mailbox. | "Looks good, send that draft" |
| `forward_mail` | Forwards an email with its attachments. Makes a draft unless told to send now. | "Forward this to my bookkeeper" |

The assistant is told to confirm recipients and wording with you before any of the four send tools. With drafts-only mode on (see Options), `send_mail`, `reply_mail` and `send_draft` are removed and `forward_mail` can only create drafts, which leaves 25 tools. `unsubscribe` then only drafts unsubscribe emails (one-click unsubscribes still work, since they send no email).

**What it cannot do:** permanently delete mail, change mailbox settings, rules or filters, read contacts or calendar, attach a file from anywhere except your outbox folder, or touch any mailbox you have not connected.

### Sending and saving files

Two folders in your home folder, created the first time they are needed:

| Folder | Used for |
|---|---|
| `~/Inbox Switchboard/Outbox` | Files you want to send. Put a file here, then ask: "Email the quote.pdf from my outbox to Sam." The assistant can attach files from this folder only. |
| `~/Inbox Switchboard/Saved` | Attachments the assistant saves for you, in subfolders if you ask ("save it to Invoices/2026-12"). Existing files are never overwritten: a second copy becomes `name (2).pdf`. |

They are separate on purpose: an email cannot get the assistant to send out a private file from elsewhere on your computer, nor to forward an attachment it saved from another email. Up to 14 MB of attachments per email, which most mail servers accept. Change either folder with the options below.

## Try it and check its score on Glama

[![Inbox Switchboard MCP server](https://glama.ai/mcp/servers/kowalcg/inbox-switchboard/badges/score.svg)](https://glama.ai/mcp/servers/kowalcg/inbox-switchboard)

Inbox Switchboard is listed on [Glama](https://glama.ai/mcp/servers/kowalcg/inbox-switchboard). There you can browse the server's tools, check its quality score, and test it online with the [MCP Inspector](https://glama.ai/mcp/inspector).

## Options

Set these as environment variables in the MCP config (`"env": { ... }`):

| Variable | Effect |
|---|---|
| `INBOX_SWITCHBOARD_NO_SEND=1` | Drafts only. Removes `send_mail`, `reply_mail` and `send_draft`, and blocks `forward_mail` from sending. Recommended while you are getting comfortable. |
| `INBOX_SWITCHBOARD_OUTBOX=/path` | The folder files may be attached from. Default `~/Inbox Switchboard/Outbox`. |
| `INBOX_SWITCHBOARD_SAVED=/path` | The folder attachments are saved into. Default `~/Inbox Switchboard/Saved`. |
| `INBOX_SWITCHBOARD_VAULT=file` | Only for computers with no password vault (for example a headless Linux server). Stores keys, sign-ins and app passwords in one file only your account can read, in `~/.config/inbox-switchboard/` or `$INBOX_SWITCHBOARD_HOME`. |

## Security

How it is built:

- **Local only.** Apart from one-click unsubscribe requests you ask for, the server talks only to your mail providers: Google (`accounts.google.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`), Microsoft (`login.microsoftonline.com`, `graph.microsoft.com`), and the IMAP and SMTP servers of the mailboxes you add. No analytics, no update checks, no third-party services. To guess who hosts a custom domain it asks your computer's normal DNS for the domain's MX records.
- **Keys live in the vault, not in files.** The Google key, a Microsoft app ID if you use your own, each mailbox sign-in and each app password are stored in the operating system's password vault: Keychain on macOS, the Secret Service keyring on Linux, and a file encrypted for your Windows account (DPAPI) on Windows. Secrets are handed to the vault on standard input, never on a command line. No secret is bundled with this repository; the only built-in value is the public Microsoft app ID.
- **The assistant never handles a key or password.** You store them yourself with `setup` and `add-imap`, which reads the app password without showing it on screen. The server tells the assistant not to ask for keys or passwords, open key files or print them.
- **Encrypted connections only.** IMAP uses TLS on port 993; SMTP uses TLS on 465 or STARTTLS on 587, and refuses to sign in to a server that does not offer encryption.
- **Upgrading is automatic.** If version 1.0 left `oauth-client.json` and `tokens.json` on disk, the first run moves them into the vault and deletes the files.
- **Careful sign-in.** The Google and Microsoft sign-ins use PKCE and a one-time state value, listen on the loopback address only (`127.0.0.1`, and `::1` for Microsoft's `localhost`), and refuse to store a mailbox unless the provider confirms the approved account owns the address you asked for (for Microsoft: one of the addresses Microsoft reports for the account), or under an address already connected through another provider. `add-imap` tests the password before saving it.
- **Least privilege that still works.** It requests Google's `gmail.modify`, which cannot permanently delete mail, and Microsoft's `Mail.ReadWrite` + `Mail.Send`. IMAP has no permission scopes: an app password gives full mailbox access, so the server itself only ever moves mail to Trash. It never runs a bare `EXPUNGE`: the only messages it removes for good are the originals of mail it has just copied to another folder (a move), a draft it has just sent, each by its exact ID, and only after checking the draft really is a draft in the Drafts folder. Discarded drafts, and the old copy of a draft it has rewritten (IMAP cannot edit a message in place), go to Trash.
- **Files stay in two folders.** Attachments can only be read from the outbox folder and saved into the saved folder; links that would lead outside them (`..`, symlinks) are refused, and saving never overwrites a file.
- **Unsubscribe links are handled with care.** Only the standard one-click unsubscribe is ever called, as a single POST to a public `https` address on port 443. Links that point to this computer, a local network or a cloud metadata address are refused, redirects are not followed, and nothing from your mailbox is sent with it. Unsubscribe pages that need clicking are handed to you to open yourself.
- **One file, no dependencies.** [`server.mjs`](plugins/inbox-switchboard/server.mjs) is about 2,500 lines, IMAP and SMTP included. You can read all of it.

What to keep in mind:

- The vault protects the key from being synced, backed up, shared or pasted by accident. It does not protect against malicious software already running under your own login, which can ask the vault the same way this tool does. Keep your computer clean and locked.
- Tested on macOS. The Linux and Windows vault paths follow each system's documented tools but have not been tested on real machines yet; please open an issue if one misbehaves.
- The server asks the assistant to confirm with you before sending. For a hard guarantee, use `INBOX_SWITCHBOARD_NO_SEND=1`.
- Email is untrusted input. A message can contain text written to trick an AI assistant; review what your assistant proposes before approving actions.
- To revoke access completely: Google, remove the app at [myaccount.google.com/permissions](https://myaccount.google.com/permissions); Microsoft, at [account.live.com/consent/Manage](https://account.live.com/consent/Manage) (personal) or [myapps.microsoft.com](https://myapps.microsoft.com/) (work); IMAP, delete the app password at your provider.

## Troubleshooting

| Problem | Fix |
|---|---|
| "Setup needed: no Google key is stored yet" | Run `npx -y inbox-switchboard setup` in your terminal after downloading the key (step 2). |
| `403 access_denied` at sign-in | The app is External + Testing and this mailbox is not a test user. Publish the app (step 1). |
| A mailbox stops working after a week | Same cause: app still in Testing. Publish it, then reconnect the mailbox. |
| "Wrong account" after approving | You picked a different Google account than the one requested. Ask for a new link. |
| "authorization has expired or was revoked" | Ask your assistant to connect that mailbox again. |
| Microsoft says the app is unverified or needs admin approval | Personal accounts can approve it. For a company Microsoft 365, ask IT to approve it or use your own app ([Outlook](#outlook-hotmail-and-microsoft-365)). |
| Microsoft: `AADSTS50011` redirect URI mismatch (your own app) | The app's redirect URI must be exactly `http://localhost` under **Public client/native (mobile & desktop)**. |
| Microsoft: "Need admin approval" | Your company restricts apps. Ask your IT admin to grant consent to the app once. |
| Microsoft: `AADSTS50020` / account not in tenant (your own app) | The app is single-organization. Re-register it for "any organizational directory and personal Microsoft accounts", or use a mailbox from that organization. |
| IMAP: `AUTHENTICATIONFAILED` or "Invalid credentials" | Use an app password, not your normal password, and check that IMAP is turned on at the provider. |
| IMAP: "I do not know the mail servers for …" | Add `--imap` and `--smtp` with the server names from your provider. |
| IMAP: search finds nothing you can see in the web mail | It searched the inbox only. Ask for `in:archive`, `in:sent` or the folder name. |

## Want it set up for you?

I build AI systems inside small and medium-sized businesses. If you would rather have this installed, connected and working with your team's inboxes in one sitting, [get in touch](https://www.gregkowalczyk.com/contact/).

Greg Kowalczyk · [gregkowalczyk.com](https://www.gregkowalczyk.com/)

## License

MIT. Not affiliated with or endorsed by Google, Microsoft, Yahoo, Apple or any other mail provider. Gmail is a trademark of Google LLC; Outlook is a trademark of Microsoft Corporation; iCloud is a trademark of Apple Inc.; Yahoo is a trademark of Yahoo Inc.
