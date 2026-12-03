# Installing Inbox Switchboard (for AI agents such as Cline)

Inbox Switchboard is a local MCP server that connects any number of mailboxes to your AI: Gmail / Google Workspace, Outlook / Microsoft 365, and IMAP providers such as Yahoo, iCloud, AOL, Fastmail, Zoho and GMX. It needs Node.js 18 or newer. There is nothing to build.

## 1. MCP config

Add this server to the MCP settings:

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

Optional: add `"env": { "INBOX_SWITCHBOARD_NO_SEND": "1" }` for drafts-only mode (recommended at first). It removes the send tools.

## 2. Provider setup (the person does this, once per provider they use)

### Gmail: Google key

The server needs the person's own Google OAuth client (Desktop app type). Do NOT ask them to paste it into the chat and do not open, read or print the downloaded `client_secret…json` file. Walk them through https://www.gregkowalczyk.com/tools/inbox-switchboard/#step-1, then tell them to run this in their own terminal:

```
npx -y inbox-switchboard setup
```

This stores the key in the computer's password vault and deletes the download.

### Outlook: Microsoft app

The person registers an app in the Microsoft Entra admin center (App registrations > New registration; account type "any organizational directory and personal Microsoft accounts"; redirect URI platform "Public client/native (mobile & desktop)" with the URI `http://localhost`), copies the Application (client) ID, and runs in their own terminal:

```
npx -y inbox-switchboard setup-microsoft <client-id>
```

### Yahoo, iCloud and other IMAP mail: app password

The person creates an app password at their provider, then runs in their own terminal (it asks for the password without showing it, tests it, and stores it in the vault):

```
npx -y inbox-switchboard add-imap you@yahoo.com
```

Never ask for the app password in the chat. Unknown providers need `--imap host:port --smtp host:port`.

## 3. Connect a mailbox

Ask the assistant: "Connect my mailbox you@yourcompany.com". For Gmail and Outlook it returns a sign-in link for the person to open and approve; for IMAP mail it returns the add-imap command above. Repeat for each mailbox. Then: "List my mailboxes."

Full guide: https://github.com/kowalcg/inbox-switchboard#readme
