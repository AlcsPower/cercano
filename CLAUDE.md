# Instrucciones para Claude Code

## Reparto de trabajo entre modelos

Opus coordina: planea, divide la tarea, asigna, revisa y aprueba. Delegá el trabajo pesado; no lo hagas vos salvo que sea más rápido que explicarlo (cambios de una o dos líneas, correcciones finales).

| Modelo | Rol | Cómo | Edita archivos |
|---|---|---|---|
| Opus | Coordinar, revisar, aprobar | Sesión principal | Solo correcciones finales |
| Sonnet | Implementar cambios, corregir errores | Subagente con `model: "sonnet"` | Sí |
| Haiku | Explorar: buscar en el código, listar, leer | Subagente con `model: "haiku"` | No |
| Modelos gratis (FreeLLMAPI) | Borradores, resúmenes, segundas opiniones | Skill `free-llm` | No (solo lectura) |

Reglas:
- Dale a cada subagente una tarea concreta y autocontenida: qué archivos, qué hacer y cómo se ve terminado.
- Revisá todo lo que devuelvan antes de darlo por bueno. Lo de los modelos gratis, con más cuidado: se equivocan más.
- Si un modelo gratis sugiere un cambio, lo aplica Sonnet u Opus después de revisarlo.
- No mandes a los modelos gratis claves, contraseñas, `.env`, ni datos personales o institucionales: salen a proveedores externos. Ante la duda, preguntá.
- Los modelos gratis tienen límites bajos (algunos 2 pedidos/min): pocas llamadas, bien definidas. Si fallan o FreeLLMAPI está cerrado, seguí con Haiku o Sonnet y avisá.
