# haos-agent-key-rotation

**Secure SSH key rotation for Home Assistant AI agent access.**

Two-key strategy with automatic rotation after every agent session — so your AI agent never leaves a permanent backdoor.

---

## The Problem

When an AI agent (Claude Code, Gemini, Kimi, or any other) gets SSH access to your Home Assistant, it leaves behind a key. That key stays active — even after the session ends. That's the actual risk, not the AI itself.

**The solution: Key rotation.** After every agent session, the key is automatically replaced. The old key becomes invalid, a new one is generated. Fully automatic.

---

## Two-Key Strategy

| Key | Purpose | Who has it |
|---|---|---|
| **Admin Key** | Manual access, emergencies | Only you — never shared with agents |
| **Agent Key** | Temporary, per session | Rotated automatically after every AI session |

The admin key is your fallback. The agent key is what gets rotated.

---

## Prerequisites

- Home Assistant OS with **Advanced SSH & Web Terminal** add-on installed
- A development machine running Linux, macOS, or Windows with WSL
- Python 3.8+
- `python-dotenv` (`pip install python-dotenv`)

---

## Setup

### Step 1: Install SSH Add-on

HAOS → Settings → Add-ons → **Advanced SSH & Web Terminal** → Install & Start

Note the `authorized_keys` button in the add-on configuration — your public keys go there later.

### Step 2: Create Project Folder

```bash
mkdir -p ~/Projects/HAOS/ssh_keys
chmod 700 ~/Projects/HAOS/ssh_keys
```

Add to `.gitignore` immediately:
```
ssh_keys/
.env
```

### Step 3: Generate Two SSH Keys

```bash
# Admin Key (permanent, only for you)
ssh-keygen -t ed25519 -C "ha-admin" \
  -f ~/Projects/HAOS/ssh_keys/id_ed25519_admin

# Agent Key (temporary, rotated after every AI session)
ssh-keygen -t ed25519 -C "ha-agent" \
  -f ~/Projects/HAOS/ssh_keys/id_ed25519_agent
```

Leave the passphrase **empty** (press Enter twice). Protection comes from rotation, not passphrase.

### Step 4: Add Public Keys to HAOS

```bash
# Output example — your key will look different:
# ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... ha-admin
cat ~/Projects/HAOS/ssh_keys/id_ed25519_admin.pub
cat ~/Projects/HAOS/ssh_keys/id_ed25519_agent.pub
```

Copy both outputs (one long line each) into the `authorized_keys` field in the Advanced SSH add-on configuration. Save → Restart add-on.

### Step 5: Test Connections

```bash
# Replace YOUR_HAOS_IP with your actual IP (e.g. 192.168.178.26)

# Test admin key
ssh -i ~/Projects/HAOS/ssh_keys/id_ed25519_admin -p 22 root@YOUR_HAOS_IP

# Test agent key
ssh -i ~/Projects/HAOS/ssh_keys/id_ed25519_agent -p 22 root@YOUR_HAOS_IP
```

Your HAOS IP → HAOS → Settings → System → Network

### Step 6: Create .env File

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
nano .env
```

**Never commit `.env` to Git. Never share it with agents.**

### Step 7: Set Up Shell Aliases

Add to `~/.bashrc` or `~/.zshrc`:

```bash
# Direct SSH login to HAOS (you only, not agents)
alias haos='ssh -i ~/Projects/HAOS/ssh_keys/id_ed25519_admin -p 22 root@YOUR_HAOS_IP'

# Rotate agent key after every AI session
alias rotate-agent-key='python3 ~/Projects/HAOS/scripts/rotate_agent_key.py'

# Rotate admin key (only when necessary)
alias rotate-admin-key='python3 ~/Projects/HAOS/scripts/rotate_agent_key.py --key-file ~/Projects/HAOS/ssh_keys/id_ed25519_admin'
```

Then: `source ~/.bashrc`

### Step 8: Set Agent Boundaries

A template `agents.md` is included in the `templates/` folder — copy it to your project root and adapt as needed:

```bash
cp templates/agents.md ./agents.md
```

This file tells every AI agent which rules apply before it starts working. Not trust — scope definition. Like telling a contractor which rooms they're allowed to enter.

---

## Usage

### Typical Workflow

```
AI agent used SSH → rotate-agent-key
                           ↓
    Old key invalid, new key active, .env updated
```

### What rotate-agent-key Does

1. Generate new ed25519 keypair with timestamp
2. Log in with **old** key → add new public key to HAOS
3. Connection test with **new** key
4. **Only if test succeeds:** Remove old key from HAOS
5. Delete old local key files
6. Update `.env` automatically

**Critical safety rule:** Steps 4 and 5 only execute if step 3 succeeds. On failure: immediate abort, old key still active, you never get locked out.

### Three Commands — That's It

```bash
haos                 # Manual SSH login (you, not agents)
rotate-agent-key     # Rotate after every AI session
rotate-admin-key     # Rotate admin key if compromised
```

---

## Repository Structure

```
haos-agent-key-rotation/
├── README.md
├── scripts/
│   └── rotate_agent_key.py
├── templates/
│   └── agents.md
├── .env.example
├── .gitignore
└── LICENSE
```

---

## Python — Not Evil

Python is not evil. One compromised library (`litellm 1.82.7/1.82.8`) was the problem — not the language. That's like banning cars because one specific tire model had a recall.

This script has **zero dependencies on LiteLLM**. You can read and verify it yourself.

Dependencies: only `python-dotenv` and Python standard library.

---

## Recommended Setup for Getting Started

- **Claude Pro** (~€20/month) — currently the most reliable way to get safe, traceable results without surprises
- **OpenCode Go** (~€10/month) as a second instance — implement with Kimi, review with Claude. Two independent models reviewing the same code dramatically reduces error risk

This is not sponsorship — it's what I use and what works.

---

## License

MIT — use it, fork it, adapt it.