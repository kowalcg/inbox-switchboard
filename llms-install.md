# Installing Inbox Switchboard (for AI agents such as Cline)

Inbox Switchboard is a local MCP server that connects any number of Gmail mailboxes to your AI. It needs Node.js 18 or newer. There is nothing to build.

## 1. MCP config

Add this server to the MCP settings:

```json
{
  "mcpServers": {
    "inbox-switchboard": {
      "command": "npx",
      "args": ["-y", "github:kowalcg/inbox-switchboard"]
    }
  }
}
```

Optional: add `"env": { "INBOX_SWITCHBOARD_NO_SEND": "1" }` for drafts-only mode (recommended at first). It removes the send tools.

## 2. Google key (the person does this, once)

The server needs the person's own Google OAuth client (Desktop app type). Do NOT ask them to paste it into the chat and do not open, read or print the downloaded `client_secret…json` file. Walk them through https://www.gregkowalczyk.com/tools/inbox-switchboard/#step-1, then tell them to run this in their own terminal:

```
npx -y github:kowalcg/inbox-switchboard setup
```

This stores the key in the computer's password vault and deletes the download.

## 3. Connect a mailbox

Ask the assistant: "Connect my mailbox you@yourcompany.com". It returns a Google sign-in link for the person to open and approve. Repeat for each mailbox. Then: "List my mailboxes."

Full guide: https://github.com/kowalcg/inbox-switchboard#readme
