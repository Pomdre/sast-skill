#!/bin/sh
# Installs the sast skill for Claude Code and opencode.
# Usage: ./install.sh [--force]
#   --force  also replace opencode agent files that already exist
set -e

force=0
[ "$1" = "--force" ] && force=1
repo=$(cd "$(dirname "$0")" && pwd)

# Skill: Claude Code and opencode both read ~/.claude/skills
skill_target="$HOME/.claude/skills/sast"
mkdir -p "$HOME/.claude/skills"
rm -rf "$skill_target"
cp -R "$repo/skills/sast" "$skill_target"
echo "Installed skill to $skill_target"

# opencode agents, only if opencode is present
opencode_dir="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
if [ -d "$opencode_dir" ] || command -v opencode >/dev/null 2>&1; then
  mkdir -p "$opencode_dir/agents"
  for file in "$repo"/opencode/agents/*.md; do
    dest="$opencode_dir/agents/$(basename "$file")"
    if [ -e "$dest" ] && [ "$force" -eq 0 ]; then
      echo "Kept existing $dest (use --force to replace it)"
    else
      cp "$file" "$dest"
      echo "Installed opencode agent $dest"
    fi
  done
else
  echo "opencode not found; skipped the opencode agents."
fi

echo "Done. Restart Claude Code or opencode to load the skill."
