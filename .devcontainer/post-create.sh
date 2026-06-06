#!/usr/bin/env bash
set -euo pipefail

echo "==> Installing uv"
# Docs: https://docs.astral.sh/uv/getting-started/installation/
curl -LsSf https://astral.sh/uv/install.sh | sh

echo
echo "==> Installing coding agents"
echo "  Installing Claude Code"
curl -fsSL https://claude.ai/install.sh | bash
echo "  Installing Cursor"
curl -fsS https://cursor.com/install | bash
echo "  Installing Codex"
curl -fsSL https://chatgpt.com/codex/install.sh | CODEX_NON_INTERACTIVE=1 sh

echo
echo "==> Configuring agent CLI PATH"
workspace_root="$(pwd)"
export PATH="$HOME/.local/bin:$HOME/.cursor/bin:$workspace_root/.venv/bin:$PATH"
agent_path_line="export PATH=\"\$HOME/.local/bin:\$HOME/.cursor/bin:$workspace_root/.venv/bin:\$PATH\""
for shell_rc in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc"; do
  touch "$shell_rc"
  if ! grep -qxF "$agent_path_line" "$shell_rc"; then
    {
      echo
      echo "# Workshop coding agent CLIs"
      echo "$agent_path_line"
    } >> "$shell_rc"
  fi
done

echo
echo "==> Installing project CLI wrappers"
uv sync

for agent_cli in claude cursor-agent codex fone ws-agent arena holdem charades; do
  if command -v "$agent_cli" >/dev/null 2>&1; then
    echo "  $agent_cli: $(command -v "$agent_cli")"
  else
    echo "  WARNING: $agent_cli was not found on PATH after installation"
  fi
done

echo
echo "==> Configuring Keyring backend"
# Configure Keyring to use simple alternative backend
mkdir -p ~/.config/python_keyring/
cat > ~/.config/python_keyring/keyringrc.cfg << 'EOF'
[backend]
default-keyring=keyrings.alt.file.EncryptedKeyring
EOF
echo "  Keyring config saved to ~/.config/python_keyring/keyringrc.cfg"

echo
echo "==> Done"
