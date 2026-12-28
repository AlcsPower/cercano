@AGENTS.md

# Notas para Claude Code

## Comandos

- Pruebas de un crate: `CERCANO_ALLOW_DEV_SIGNING_KEY=1 cargo test -p cercano-api` (también `audit-core`, `cercano-audit`, `cercano-build`). Sin la variable fallan las pruebas que firman; no la uses fuera de pruebas.
- Suite completa, como en CI: `CERCANO_ALLOW_DEV_SIGNING_KEY=1 cargo test --workspace --all-targets --all-features`. Tarda varios minutos: mientras trabajas, prueba solo el crate afectado y ejecuta la suite una vez antes del PR.
- Lint: `cargo fmt --all -- --check` y `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- Consola, dentro de `console-web/`: `npm ci`, `npm run build` (incluye `tsc`) y `npm run lint:design`. No hay pruebas unitarias. Sin servidor: `VITE_DEMO_MODE=true npm run dev`.
- Licencias y parches: `bash tools/check-license-headers.sh` y `bash tools/check-patches.sh`.
- Laboratorio LAN: `./tests/lab/lab.sh up`, `smoke` y `down` (en Windows, `lab.ps1`).

## Dónde está el código

- `control-plane/audit-core/` es el crate de auditoría. `audit-core/` y `server/` en la raíz están vacíos.
- El cliente y el servidor reales están en `vendor/client/` y `vendor/server/`, fuera del workspace de Cargo de la raíz.
- Las migraciones de `cercano-api` están en `control-plane/cercano-api/src/db.rs`. Añade una versión nueva; no cambies una existente.

## Cambios en `vendor/`

- `vendor/` se versiona con los parches ya aplicados. Un cambio incluye, en el mismo PR, el archivo de `patches/`, el resultado en `vendor/` y la entrada en `patches/INDEX.md`.
- `check-patches.sh` comprueba el último commit, no los cambios sin confirmar: ejecútalo después de hacer commit.
- `tools/apply-patches` puede dar por aplicado un parche que no lo está; no lo uses como prueba.
- `vendor/client/AGENTS.md` es la guía de RustDesk: sirve como referencia técnica del cliente, pero en proceso, parches y marca mandan las reglas de Cercano.

## Trampas

- `cercano-build` sin un binario base real empaqueta un stub que no arranca (B-002). Que el instalador se genere y se firme no demuestra que funcione: hay que ejecutarlo en Windows.
- El repositorio es público: comunica las vulnerabilidades sin corregir al dueño en la conversación, nunca en archivos, commits ni PR (`AGENTS.md` §7).
- `PROJECT.md` es histórico (F4 y F4.5). El estado sale de las tablas de `docs/status/TAREAS.md` y de `docs/status/BLOCKERS.md`; si no coinciden con el código, dilo.
- Las ramas salen de `main` y los PR van a `main`.
