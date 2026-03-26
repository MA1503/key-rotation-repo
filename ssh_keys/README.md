# SSH Keys Setup

This directory contains SSH keys for accessing Home Assistant OS.
**Key files themselves are not in Git** (see `.gitignore`).

## Two-Key Strategy

| Key | Filename | Purpose | Managed by |
|-----|----------|---------|------------|
| Admin Key | `id_ed25519_admin` | Manual SSH access for you | Only manually, never by scripts |
| Agent Key | `id_ed25519_agent` | Automated script access | `rotate_agent_key.py` rotates it |

The agent key is considered potentially compromised after every use and is automatically replaced by the rotation script.

## Initial Setup

### 1. Create Admin Key (permanent, yours only)

```bash
ssh-keygen -t ed25519 -C "ha-admin" \
  -f ./ssh_keys/id_ed25519_admin
chmod 600 ./ssh_keys/id_ed25519_admin
chmod 644 ./ssh_keys/id_ed25519_admin.pub
```

Add Admin Public Key to HAOS:
```bash
ssh-copy-id -i ./ssh_keys/id_ed25519_admin.pub \
  -p YOUR_SSH_PORT root@YOUR_HA_IP
```

### 2. Create First Agent Key

```bash
ssh-keygen -t ed25519 -C "ha-agent" -N "" \
  -f ./ssh_keys/id_ed25519_agent
chmod 600 ./ssh_keys/id_ed25519_agent
chmod 644 ./ssh_keys/id_ed25519_agent.pub
```

Add Agent Public Key to HAOS:
```bash
cat ./ssh_keys/id_ed25519_agent.pub | \
  ssh -i ./ssh_keys/id_ed25519_admin \
  -p YOUR_SSH_PORT root@YOUR_HA_IP \
  "cat >> ~/.ssh/authorized_keys"
```

### 3. Configure .env

```bash
cp .env.example .env
# Set HA_SSH_KEY to the path of your agent key
```

### 4. Check Directory Permissions

```bash
chmod 700 ./ssh_keys/
```

## Key Rotation

After every AI session, rotate the agent key:

```bash
python3 scripts/rotate_agent_key.py
# or with alias:
rotate-agent-key
```

What the script does:
1. Generate new ed25519 keypair with timestamp
2. Log in with **old** key → add new public key to HAOS
3. Test connection with **new** key
4. **Only if test succeeds:** Remove old key from HAOS
5. Delete old local key files
6. Update `.env` automatically

The admin key is **never** touched.

## Troubleshooting

**Agent key rotation failed (Phase 3):**
- Old key is still active, new key exists locally
- Test manually: `ssh -i ssh_keys/id_ed25519_agent -p PORT root@HOST echo ok`
- If OK: Run script again
- If not OK: Use admin key and check authorized_keys manually

**Both keys in authorized_keys (Phase 4 failed):**
- Login with admin key: `ssh -i ssh_keys/id_ed25519_admin -p PORT root@HOST`
- `cat ~/.ssh/authorized_keys` — remove old entry manually
