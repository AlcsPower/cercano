#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Cercano Contributors
#
# Comprueba que patches/ y el vendor/ commiteado cuenten la misma historia (AGENTS.md §5):
# revierte todos los parches en orden inverso sobre una copia limpia del HEAD y los vuelve a aplicar
# en orden. Falla si alguno no se revierte o no se aplica, o si el árbol resultante difiere del HEAD,
# que es lo que pasa cuando alguien edita vendor/ sin actualizar su parche. No modifica el árbol de trabajo.
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "$ROOT_DIR"

shopt -s nullglob
patches=(patches/*.patch)
shopt -u nullglob

if [[ ${#patches[@]} -eq 0 ]]; then
  echo "INFO: No hay parches en patches/. Nada que comprobar."
  exit 0
fi

tmp="$(mktemp -d)"
trap 'git worktree remove --force "$tmp/wt" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
git worktree add --detach -q "$tmp/wt" HEAD
cd "$tmp/wt"

fail() {
  echo "ERROR: $1" >&2
  echo "       vendor/ y patches/ no coinciden: no se edita vendor/ a mano, el cambio va como parche (AGENTS.md §5)." >&2
  exit 1
}

for ((i = ${#patches[@]} - 1; i >= 0; i--)); do
  git apply -p1 --reverse "${patches[$i]}" 2>&1 || fail "${patches[$i]} no se revierte sobre el árbol commiteado."
done

for patch in "${patches[@]}"; do
  git apply -p1 "$patch" 2>&1 || fail "$patch no se aplica tras revertir la secuencia completa."
done

if [[ -n "$(git status --porcelain)" ]]; then
  git status --short >&2
  fail "tras revertir y reaplicar los ${#patches[@]} parches el árbol difiere del HEAD."
fi

echo "OK: los ${#patches[@]} parches se revierten y se reaplican sin diferencias respecto al HEAD."
