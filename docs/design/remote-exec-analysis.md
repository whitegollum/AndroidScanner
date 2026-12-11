<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 WGnetAudit contributors -->

# Análisis: ejecución remota de comandos (estilo PsExec) como administración remota

**Estado:** análisis previo, sin implementar. Decisión pendiente del usuario.
**Contexto:** WGnetAudit ya tiene cliente SMB de solo lectura (FR-INT-23, D-56) sobre smbj
con DCE/RPC hecho a mano (`SrvsvcRpc`). Esto reutiliza ese transporte de tuberías con nombre.

---

## 1. Qué pide el usuario y por qué es legítimo

> «Ejecución remota en un servidor. No como exploit, sino como mecanismo de administración
> remota, pues requiere credenciales válidas a través de IPC$ por NetBIOS.»

La distinción es correcta y real. PsExec (Sysinternals, firmado por Microsoft) es una
herramienta de administración estándar. Lo que lo separa de un exploit:

- **Requiere credenciales válidas de administrador local** sobre el host de destino. No hay
  escalada ni vulnerabilidad: es autenticación legítima.
- **Usa canales administrativos publicados por Windows**: `IPC$` → tubería `\PIPE\svcctl` →
  Service Control Manager (MS-SCMR). Son los mismos que usa `sc.exe \\host`.
- En una auditoría autorizada de la propia LAN, es administración, no ataque.

Esto encaja con los guardarraíles que ya tienes (ETH-01 solo LAN auditable, credenciales en
memoria, manual, sin reintentos). **Pero cruza una línea que hasta ahora no habíamos cruzado:**
es la **primera operación de escritura y de ejecución** de toda la app. Todo lo demás —SMB
incluido— es de solo lectura (`SmbBrowser`: «No hay ninguna operación de escritura»). Por eso
el análisis pesa tanto la parte de diseño ético como la técnica.

---

## 2. Cómo funciona PsExec por dentro

Flujo clásico de PsExec / impacket `psexec`:

1. Autentica por SMB contra `ADMIN$` / `IPC$` con credenciales de admin.
2. **Copia un ejecutable de servicio** (`PSEXESVC.exe`) a `ADMIN$` (= `C:\Windows`) por SMB.
3. Abre el **Service Control Manager** por `\PIPE\svcctl` (RPC MS-SCMR): `ROpenSCManagerW`.
4. `RCreateServiceW` — crea un servicio que apunta al binario.
5. `RStartServiceW` — lo arranca; el proceso corre **como SYSTEM**.
6. E/S por tuberías con nombre (`\pipe\psexecsvc` stdin/stdout/stderr) para shell interactiva.
7. `RControlService(STOP)` + `RDeleteServiceW` — para y borra el servicio; borra el binario.

### Variantes (impacket) y cuál nos conviene

| Técnica | Transporte | ¿Suelta binario? | Nota |
|---|---|---|---|
| **psexec** | svcctl + ADMIN$ | **Sí** (PSEXESVC) | Shell interactiva por pipe. AV lo marca. |
| **smbexec** | svcctl + C$ | **No** | `binPath = cmd /c "comando > salida.txt"`. Un servicio por comando. |
| **atexec** | atsvc (Task Scheduler) | No | Registra tarea, la ejecuta, lee salida. |
| **wmiexec** | DCOM/WMI (135 + dinámico) | No | Otro protocolo, no SMB. |

**Recomendación para WGnetAudit: el modelo `smbexec` (svcctl sin binario).** Razones:

- **Somos una app Android.** No es realista compilar, firmar y empotrar en el APK un
  `PSEXESVC.exe` de Windows para soltarlo en el destino: es un lastre de binario firmado que
  cualquier EDR borra, y añade superficie de confianza enorme. El modelo smbexec **no suelta
  ningún ejecutable**: el `binPath` del servicio *es* el comando (`%COMSPEC% /Q /c "..."`).
- La única escritura remota necesaria es que el comando **redirige su salida a un fichero**
  temporal en `C$` (`C:\Windows\Temp\...`), que luego **leemos con el `read()` que ya tienes**
  y **borramos** (`DiskShare.rm`). Superficie de escritura mínima: ni siquiera subimos el
  fichero de salida, lo crea el propio comando en el destino.

---

## 3. Qué habría que construir sobre tu stack actual

Lo bueno: **el transporte ya está resuelto.** `SmbBrowser.shares()` ya abre `IPC$` como
`PipeShare`, abre una tubería con nombre y le pasa `transact`/`read` vía la interfaz `RpcPipe`.
`SrvsvcRpc` ya demuestra el patrón de NDR a mano (BIND + request, `Le`/`Reader`, acotado y
hostil-por-defecto). Esto se replica para svcctl.

### 3.1 Nuevo `SvcctlRpc` (el grueso del trabajo)

Un objeto análogo a `SrvsvcRpc` pero contra la interfaz **svcctl**
`367abb81-9844-35f1-ad32-98f038001003 v2.0` (bind distinto). Operaciones MS-SCMR a marshalar
en NDR:

- `ROpenSCManagerW(machine, db, access)` → `SC_HANDLE` (handle de contexto de 20 bytes) + código.
- `RCreateServiceW(scm, name, display, access, type=0x10 OWN_PROCESS, start=3 DEMAND,
  errCtl, binPath, ...nulos..., password=null)` → `SC_HANDLE`.
- `RStartServiceW(svc, argc=0, argv=null)` → arranca (devuelve ~1053 «no respondió», pero el
  comando ya corrió; es esperado en el modelo smbexec).
- `RControlService(svc, STOP=1, &status)`.
- `RDeleteServiceW(svc)`.
- `RCloseServiceHandle(handle)`.

Complejidad vs. `SrvsvcRpc`: **bastante mayor**. Hay que manejar handles de contexto de 20
bytes que se reusan entre llamadas, cadenas anchas NDR (conformant/varying), máscaras de
acceso, y **códigos de error Win32** (no `NtStatus`). Es el mismo estilo de código, pero más
superficie. Estimación: ~1.5–2× `SrvsvcRpc`.

### 3.2 Captura de salida y limpieza

- Conectar `C$` (o `ADMIN$`) como `DiskShare` — ya existe `connectShare`.
- `read()` del fichero temporal — **ya lo tienes**.
- **Nuevo**: exponer `DiskShare.rm(path)` para borrar el temporal. Única adición de «escritura».
- Sondeo: tras arrancar, el comando es asíncrono; sondear el fichero de salida hasta que
  estabilice o el servicio desaparezca, con **timeout** y tamaño máximo (como `MAX_RESPONSE`).

### 3.3 Capa de app

- **Pantalla separada y claramente etiquetada** «Administración remota» / «Ejecución remota»,
  alcanzable **solo** desde un host Windows donde el usuario ya entró con credenciales de admin
  por SMB. Reutiliza la sesión/credenciales del cliente SMB (FR-INT-06, en memoria).
- Mini-terminal: entrada de comando, salida, `cwd` mantenido en cliente (prefijando cada
  comando), historial de lo ejecutado.
- `SvcctlSession` como interfaz (igual que `SmbSession`) para tests con PDUs scripteados.

---

## 4. Diseño que lo mantiene en «administración», no en «herramienta de ataque»

Esta es la parte que decide si lo construimos bien. Lo que lo mantiene del lado legítimo:

1. **Credenciales de admin explícitas por sesión**, tecleadas por el usuario. smbj con NTLM ya
   hace solo auth por contraseña, **no pass-the-hash** → mantener así. Sin spraying, sin
   reutilización, sin automatizar desde hallazgos (§1.4).
2. **Solo LAN auditable** (ETH-01 / `Targets.requireAuditable`, ya en `SmbBrowser.init`).
3. **Solo Windows + solo admin.** Contra Samba/NAS el bind a svcctl falla → mensaje claro «este
   servidor no admite ejecución remota». Sin admin → `ACCESS_DENIED` esperado. Refuerza que es
   administración.
4. **Transparencia total, cero evasión.** Servicio con **nombre visible y fijo** (p. ej.
   `WGnetAuditExec`), display name honesto. **Nada** de ofuscación, nombres aleatorios,
   persistencia ni bypass de EDR. Al contrario: avisar al usuario de que su propio EDR puede
   alertar/bloquear (evento 7045 de instalación de servicio) — es correcto y honesto.
5. **Limpieza garantizada**: parar + borrar el servicio y borrar el temporal **siempre**,
   incluso ante error o cancelación (`finally`, como el patrón `perform` del `SmbViewModel`).
6. **Consentimiento por comando.** Tratar cada ejecución como «permiso explícito requerido»:
   diálogo que muestra el comando exacto y el servicio que se creará antes de lanzarlo.
7. **Registro de auditoría** de qué se ejecutó y cuándo, visible y exportable.

---

## 5. Riesgos y limitaciones (honestos)

- **Requiere admin local en el destino** (SC_MANAGER_CREATE_SERVICE + `ADMIN$`/`C$`). Sin eso,
  no funciona — y así debe ser.
- **Todo EDR/AV lo marca.** La creación remota de servicios vía svcctl es un IOC de primer orden
  (lo usa el ransomware para movimiento lateral). En la LAN propia del usuario está bien, pero
  hay que **avisarlo en la UI**.
- **Ruido en el log de eventos**: un evento 7045 por comando en el modelo smbexec. Es visible, y
  eso es bueno para una herramienta honesta.
- **Limpieza robusta es crítica**: un servicio o temporal huérfano es un fallo de calidad y de
  seguridad. Necesita tests que cubran cancelación y error.
- **Timing de salida**: el arranque devuelve antes de que el comando termine; el sondeo con
  timeout puede truncar comandos largos. Documentar el límite.
- **No interactivo real**: shell «semi-interactiva» (comando→salida), no un PTY. Para una
  herramienta de auditoría es suficiente y más seguro.
- **Superficie de código nueva** (NDR de svcctl + handles) = más a mantener y a fuzzear.

---

## 6. Propuesta de milestone (si decides seguir)

**M17 — Ejecución remota de administración (FR-INT-24, D-57)**

Nuevos requisitos de spec antes del código (flujo spec-driven):

- **FR-INT-24**: ejecución remota de comandos sobre host Windows con credenciales de admin, vía
  svcctl (MS-SCMR) sobre `IPC$`, modelo smbexec (sin binario soltado), solo lectura de salida,
  limpieza garantizada.
- **§ seguridad** dedicada: consentimiento por comando, auditoría, limpieza garantizada, sin
  evasión/persistencia, solo Windows+admin, solo LAN auditable, sin automatizar desde hallazgos.
- **D-57**: decisión de usar el modelo smbexec (svcctl sin binario) en vez de PsExec clásico, y
  por qué (app Android, no soltar binarios, mínima escritura).

Trabajo de código:

1. `SvcctlRpc` (NDR a mano) + `SvcctlSession` + tests con PDUs scripteados (como `SrvsvcRpc`).
2. `DiskShare.rm` del temporal; lectura de salida reutiliza `read()`.
3. ViewModel + pantalla «Administración remota» con confirmación por comando, aviso de EDR,
   registro de auditoría, limpieza en `finally`.
4. Detección Windows (bind svcctl) y mensajes para no-Windows / no-admin.
5. Tests: flujo feliz, cancelación con limpieza, error con limpieza, servidor no-Windows,
   credenciales sin admin, salida truncada por timeout, datos hostiles al parser NDR.

Tamaño estimado: comparable a M16, con más peso en NDR y en pruebas de limpieza.

---

## 7. Recomendación

Es **viable y legítimo** sobre tu stack actual, y reutiliza bien el transporte de tuberías que
ya tienes. La recomendación es:

- **Sí**, pero con el **modelo smbexec (svcctl sin binario)**, no PsExec clásico con binario.
- Con la **capa de seguridad del §4 como parte no negociable de la spec**, no como extra: esta
  es la función más sensible de toda la app y lo que la mantiene como herramienta de
  administración/auditoría y no de ataque.
- Como **M17** siguiendo tu flujo: actualizar `specs/SPEC.md` (FR-INT-24, §seguridad, D-57)
  **antes** de escribir código.
