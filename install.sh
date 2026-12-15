#!/usr/bin/env bash
set -euo pipefail

TARGET="${ZEROBLUFF_HOME:-$HOME/.claude/skills/zerobluff}"
REPO_URL="https://github.com/7AK3SH1/zerobluff.git"

echo "Installing ZeroBluff skill to $TARGET ..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

git clone --depth 1 "$REPO_URL" "$TMP_DIR" >/dev/null 2>&1
rm -rf "$TARGET"
mkdir -p "$TARGET"
cp "$TMP_DIR/SKILL.md" "$TMP_DIR/LICENSE" "$TMP_DIR/NOTICE" "$TARGET/"
cp -R "$TMP_DIR/scripts" "$TMP_DIR/references" "$TARGET/"

echo "ZeroBluff installed successfully at $TARGET"
echo "Verify: python3 \"$TARGET/scripts/zerobluff.py\" --version"
