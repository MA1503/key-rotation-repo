# Agent Access Rules

This file defines the boundaries for AI agents accessing your Home Assistant system.

**Applies to:** Claude, Kimi, Gemini, and any other AI agents in this workspace.

---

## Security Rules — Always Apply, No Exceptions

### 1. Credential Files: NEVER read, search, or open

Not "just for a moment", not even if the user didn't explicitly forbid it.
These files are forbidden:

| File / Directory | Why forbidden |
|------------------|---------------|
| `ssh_keys/` (entire directory) | SSH Private Keys — never read content |
| `.env` | Central credentials — use variable names only |
| Any file with "secret", "key", "password", "token" in the name | Likely contains credentials |

### 2. SSH: No Self-Access

An agent must **not assemble SSH commands itself** or **search for SSH keys**.
If SSH is needed → check `.env` for `HA_SSH_KEY`.

### 3. Never Hardcode Credentials

In scripts, configs, and docs never enter real values. Always use variable names from `.env`.

---

## Two-Key Strategy

| Key | Variable | Who may use |
|-----|----------|-------------|
| Agent Key | `HA_SSH_KEY` in `.env` | Agents — for tasks |
| Admin Key | **not in `.env`** | Only the user manually — TABOO for agents |

### Requesting Access

1. Check if `HA_SSH_KEY` is set in `.env`
2. **Yes** → Use SSH freely for the task
3. **No** → Tell the user **why** SSH is needed. The user decides and enters it in `.env`.

Also via SSH: Forbidden files (credentials, secrets) must not be read.

---

## After Every Session

The user rotates the agent key manually:
```bash
rotate-agent-key   # Script: scripts/rotate_agent_key.py
```

The script runs autonomously — no agent needs to call or start it.

---

## Available Environment Variables

These variable names are defined in `.env`. Agents know the names, never the values.

| Variable | Description |
|----------|-------------|
| `HA_HOST` | Home Assistant IP |
| `HA_PORT` | HA Web Port (8123) |
| `HA_SSH_PORT` | SSH Port |
| `HA_SSH_USER` | SSH User |
| `HA_SSH_KEY` | Path to active agent SSH key (user enters this) |
| `HA_AGENT_TOKEN` | HA Long-Lived Access Token for REST API (user enters this) |

---

## Recommended Workflow

1. **Before changes** create backup on HA:
   ```bash
   cp /config/configuration.yaml /config/configuration.yaml.bak.$(date +%Y%m%d_%H%M%S)
   ```

2. **After changes** check:
   ```bash
   ha core check
   ```

3. **Restart** only if needed:
   ```bash
   ha core restart
   ```

---

## License

This is a template — adapt to your specific needs and security requirements.
