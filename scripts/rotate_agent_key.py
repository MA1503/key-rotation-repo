#!/usr/bin/env python3
import os
import sys
import shlex
import argparse
import subprocess
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"
SSH_KEYS_DIR = PROJECT_ROOT / "ssh_keys"


def load_env(key_var: str) -> dict:
    if not ENV_FILE.exists():
        print(f"FEHLER: .env nicht gefunden. Kopiere .env.example und passe sie an.", file=sys.stderr)
        sys.exit(1)

    load_dotenv(ENV_FILE)

    required = ["HA_HOST", "HA_SSH_PORT", "HA_SSH_USER", key_var]
    missing = [k for k in required if not os.getenv(k)]
    if missing:
        print(f"FEHLER: Fehlende Variablen in .env: {', '.join(missing)}", file=sys.stderr)
        sys.exit(1)

    env = {k: os.getenv(k) for k in required}
    env["HA_SSH_KEY"] = env.pop(key_var)
    return env


def get_old_key_comment(pub_key_path: Path) -> str:
    if not pub_key_path.exists():
        print(f"FEHLER: Alter Public Key nicht gefunden: {pub_key_path}", file=sys.stderr)
        sys.exit(1)
    
    content = pub_key_path.read_text().strip()
    parts = content.split()
    if len(parts) < 3:
        print("FEHLER: Public Key Format ungültig", file=sys.stderr)
        sys.exit(1)
    
    return parts[2]


def generate_new_keypair() -> tuple[Path, Path, str]:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    new_comment = f"haos_agent_{timestamp}"
    new_key_name = f"id_ed25519_agent_{timestamp}"
    new_key_path = SSH_KEYS_DIR / new_key_name
    new_pub_path = SSH_KEYS_DIR / f"{new_key_name}.pub"

    SSH_KEYS_DIR.chmod(0o700)

    result = subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-C", new_comment, "-N", "", "-f", str(new_key_path)],
        capture_output=True, text=True
    )

    if result.returncode != 0:
        print(f"FEHLER bei Key-Generierung: {result.stderr}", file=sys.stderr)
        sys.exit(1)

    new_key_path.chmod(0o600)
    new_pub_path.chmod(0o644)

    return new_key_path, new_pub_path, new_comment


def ssh_execute(env: dict, key_path: Path, command: str) -> tuple[int, str, str]:
    ssh_cmd = [
        "ssh",
        "-i", str(key_path),
        "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes",
        "-p", env["HA_SSH_PORT"],
        f"{env['HA_SSH_USER']}@{env['HA_HOST']}",
        command
    ]
    result = subprocess.run(ssh_cmd, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def add_new_key_to_authorized_keys(env: dict, old_key_path: Path, new_pub_content: str) -> bool:
    cmd = f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo {shlex.quote(new_pub_content.strip())} >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    
    returncode, stdout, stderr = ssh_execute(env, old_key_path, cmd)
    
    if returncode != 0:
        print(f"FEHLER: Konnte neuen Key nicht zu authorized_keys hinzufügen: {stderr}", file=sys.stderr)
        return False
    
    print("  [OK] Neuer Public Key zu authorized_keys hinzugefügt")
    return True


def test_new_key_connection(env: dict, new_key_path: Path) -> bool:
    print("  [Phase 3] Teste SSH-Login mit neuem Key...")
    
    returncode, _, _ = ssh_execute(env, new_key_path, "echo ok")
    
    if returncode != 0:
        print(f"FEHLER: SSH-Login mit neuem Key fehlgeschlagen!", file=sys.stderr)
        print(f"  → Alter Key noch aktiv auf HAOS", file=sys.stderr)
        print(f"  → Neuer Key lokal vorhanden, aber nicht aktiv", file=sys.stderr)
        print(f"  → Recovery: Lokal neuen Key {new_key_path} manuell löschen", file=sys.stderr)
        return False

    print("  [OK] SSH-Login mit neuem Key erfolgreich")
    return True


def remove_old_key_from_authorized_keys(env: dict, new_key_path: Path, old_comment: str) -> bool:
    print("  [Phase 4] Entferne alten Key aus authorized_keys...")
    
    read_cmd = "cat ~/.ssh/authorized_keys"
    returncode, stdout, stderr = ssh_execute(env, new_key_path, read_cmd)
    
    if returncode != 0:
        print(f"FEHLER: Konnte authorized_keys nicht lesen: {stderr}", file=sys.stderr)
        return False
    
    lines = stdout.strip().split("\n")
    filtered_lines = []
    removed = False
    
    for line in lines:
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[2] == old_comment:
            removed = True
            continue
        filtered_lines.append(line)
    
    if not removed:
        print("WARNUNG: Alter Key nicht in authorized_keys gefunden", file=sys.stderr)
    
    new_content = "\n".join(filtered_lines) + "\n"

    write_cmd = f"printf '%s' {shlex.quote(new_content)} > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    returncode, _, stderr = ssh_execute(env, new_key_path, write_cmd)
    
    if returncode != 0:
        print(f"FEHLER: Konnte authorized_keys nicht aktualisieren: {stderr}", file=sys.stderr)
        return False
    
    print("  [OK] Alter Key aus authorized_keys entfernt")
    return True


def cleanup_local_files(old_key_path: Path, old_pub_path: Path, new_key_path: Path, new_pub_path: Path) -> None:
    print("  [Phase 5] Lokales Aufräumen...")
    
    old_key_path.unlink(missing_ok=True)
    print(f"  [OK] Alte Key-Datei gelöscht: {old_key_path}")
    old_pub_path.unlink(missing_ok=True)
    print(f"  [OK] Alte pub-Datei gelöscht: {old_pub_path}")
    
    new_key_path.rename(old_key_path)
    new_pub_path.rename(old_pub_path)
    print(f"  [OK] Neuer Key umbenannt auf: {old_key_path}")


def update_env_file(new_key_path: Path) -> bool:
    print("  Aktualisiere .env...")
    
    content = ENV_FILE.read_text()
    lines = content.splitlines(keepends=True)
    updated = False

    for i, line in enumerate(lines):
        if line.startswith("HA_SSH_KEY="):
            lines[i] = f"HA_SSH_KEY={new_key_path}\n"
            updated = True
            break

    if not updated:
        print("WARNUNG: HA_SSH_KEY in .env nicht gefunden!", file=sys.stderr)
        return False

    ENV_FILE.write_text("".join(lines))
    print(f"  [OK] .env aktualisiert: HA_SSH_KEY={new_key_path}")
    return True


def main():
    parser = argparse.ArgumentParser(description="SSH Key Rotation für HAOS")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--key", default="HA_SSH_KEY",
                       help="Name der .env-Variable mit dem zu rotierenden Key (default: HA_SSH_KEY)")
    group.add_argument("--key-file",
                       help="Direkter Pfad zum privaten Key (umgeht .env — für Admin-Key)")
    args = parser.parse_args()

    env = load_env(args.key)

    if args.key_file:
        env["HA_SSH_KEY"] = args.key_file
        print(f"=== SSH Key Rotation [--key-file] ===\n")
    else:
        print(f"=== SSH Key Rotation [{args.key}] ===\n")
    old_key_path = Path(env["HA_SSH_KEY"]).resolve()
    try:
        old_key_path.relative_to(SSH_KEYS_DIR.resolve())
    except ValueError:
        print(f"FEHLER: HA_SSH_KEY muss innerhalb von {SSH_KEYS_DIR} liegen", file=sys.stderr)
        sys.exit(1)
    old_pub_path = Path(str(old_key_path) + ".pub")
    
    print("[Phase 1] Vorbereitung")
    print(f"  Alter Key: {old_key_path}")
    
    old_comment = get_old_key_comment(old_pub_path)
    print(f"  Alter Kommentar: {old_comment}")
    
    new_key_path, new_pub_path, new_comment = generate_new_keypair()
    print(f"  Neuer Key generiert: {new_key_path}")
    print(f"  Neuer Kommentar: {new_comment}")
    
    print("\n[Phase 2] Trage neuen Key auf HAOS ein")
    new_pub_content = new_pub_path.read_text()
    
    if not add_new_key_to_authorized_keys(env, old_key_path, new_pub_content):
        print("\nFEHLER: Phase 2 fehlgeschlagen. Lokalen Key löschen...", file=sys.stderr)
        new_key_path.unlink(missing_ok=True)
        new_pub_path.unlink(missing_ok=True)
        sys.exit(1)
    
    print("\n[Phase 3] Verbindungstest mit neuem Key")
    if not test_new_key_connection(env, new_key_path):
        print("\nFEHLER: Phase 3 fehlgeschlagen. Bitte Recovery manuell durchführen.", file=sys.stderr)
        sys.exit(1)
    
    print("\n[Phase 4] Entferne alten Key aus authorized_keys")
    if not remove_old_key_from_authorized_keys(env, new_key_path, old_comment):
        print("\nFEHLER: Phase 4 fehlgeschlagen.", file=sys.stderr)
        sys.exit(1)
    
    print("\n[Phase 5] Lokales Aufräumen")
    cleanup_local_files(old_key_path, old_pub_path, new_key_path, new_pub_path)
    
    # WICHTIG: update_env_file muss old_key_path verwenden (Ziel nach Umbenennen)
    if not update_env_file(old_key_path):
        print("\nWARNUNG: .env konnte nicht aktualisiert werden!", file=sys.stderr)
        print(f"Bitte manuell anpassen: HA_SSH_KEY={old_key_path}", file=sys.stderr)
    
    print("\n=== Rotation erfolgreich ===")
    print(f"Neuer Key: {old_key_path}")
    sys.exit(0)


if __name__ == "__main__":
    main()
