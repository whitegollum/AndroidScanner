# SPEC-002 — Control remoto de un dispositivo *Bruce* por serial (USB) desde WGnetAudit

| Campo | Valor |
|---|---|
| Estado | En implementación: MB-0, MB-1, MB-2 y MB-3 (réplica de pantalla) hechos (§7); MB-4 (modo interfaz) pendiente de definir. Todas las decisiones D-B01…D-B06 resueltas (ver §2.5, §4 y §10) |
| Fecha | 2026-11-20 |
| Relación | Subsistema nuevo de [SPEC-001](SPEC.md). No sustituye nada; añade una nueva área funcional |
| Metodología | Spec Driven Development: este documento es la fuente de verdad del subsistema antes de escribir código |
| Licencia del subsistema | **GPL-3.0-or-later** (D-B01: reimplementación limpia, sin código AGPL). Igual que el proyecto base |

---

## 1. Visión y alcance

### 1.1 Objetivo
Permitir que WGnetAudit, ejecutándose en un móvil Android, **controle por cable USB (serial) un dispositivo Bruce** conectado al teléfono. "Bruce" es un firmware ofensivo para placas ESP32 (M5Stack, LILYGO, etc.) con una CLI accesible por el puerto serie. La app actúa como **consola/terminal serie + ejecutor de comandos** del dispositivo, de forma análoga a la app companion oficial pero integrada en WGnetAudit.

Encaja con el hito **M17 (ejecución remota de administración)** ya previsto en SPEC-001 y con el carácter de herramienta de seguridad de la app.

### 1.2 Qué es un "Bruce Computer"
Placa ESP32 con el firmware **Bruce** (repo `BruceDevices/firmware`, antes `pr3y/Bruce`, licencia AGPL-3.0). Expone:
- Una **CLI por serie** (p. ej. familia de comandos `wire uart|i2c|spi|jtag|cont ...`, además de los comandos de sus herramientas).
- Una **WebUI por red** (Wi-Fi/HTTP) con navegador de pantalla y otras funciones.
- La misma **réplica de pantalla por serie**: comandos `display dump|start|stop` y `nav <botón>` (ver MB-3).

### 1.3 Alcance (v1 del subsistema)
Dentro:
1. Detectar y conectar el dispositivo por **USB-OTG** (modo host).
2. **Terminal serie** interactivo bidireccional (enviar texto, recibir texto en vivo).
3. **Paleta de comandos** Bruce: catálogo editable de comandos de la CLI con envío de un toque y argumentos.
4. Gestión de conexión: baudios, fin de línea, reconexión, registro de sesión exportable.

Fuera (v1, decisiones abajo):
- **Flasheo de firmware**: **fuera de alcance** (D-B05). No se implementa.

Dentro desde 2026-11-20 (D-B04 revisada): **réplica de pantalla por el mismo cable USB** y tres modos de la consola, que se alternan pulsando el título: línea de comandos, réplica de pantalla e interfaz de usuario (este último, pendiente de definir).
- Enviar/orquestar *ataques* desde la app: la app es una **consola**; no empaqueta ni automatiza payloads ofensivos (coherente con "Fuera de alcance" de SPEC-001 §1.4).

### 1.4 Usuarios
Perfil P2 (avanzado/entusiasta) de SPEC-001. Requiere hardware Bruce y cable OTG; no es una función del flujo doméstico P1.

---

## 2. Análisis legal (bloqueante)

> **Conclusión corta:** *Sí es legalmente posible* clonar/mergear desde `brucedevices/App`, pero introduce obligaciones AGPL-3.0 que cambian la licencia efectiva del producto. **Decisión tomada (D-B01): Ruta B — reimplementación limpia (clean-room), sin copiar código AGPL, para mantener el repo GPL-3.0-or-later puro.** El resto de esta sección se conserva como justificación de por qué se evita la vía AGPL.

### 2.1 Punto de partida
- `brucedevices/App` (app companion): **AGPL-3.0**.
- `BruceDevices/firmware` (firmware Bruce): **AGPL-3.0**.
- WGnetAudit: **GPL-3.0-or-later** (D-03), con `checkSpdxHeaders` que exige cabecera SPDX por fichero y `:app:licenseeRelease` que **rechaza dependencias** con licencia no permitida (hoy: Apache-2.0, MIT, BSD-3-Clause, ISC, y SQLCipher/BouncyCastle por URL).

### 2.2 ¿Es compatible AGPL-3.0 con GPL-3.0-or-later?
**Sí, explícitamente.** La GPLv3 contiene una cláusula (sección 13) que autoriza combinar código GPLv3 con código AGPLv3 en una sola obra y distribuirla. En esa combinación, la GPL sigue aplicando a la parte GPL, pero —según la propia GPLv3— *"the special requirements of the GNU Affero General Public License, section 13, concerning interaction through a network"* se aplican a la combinación. Como WGnetAudit es GPL-3.0-**or-later**, la compatibilidad con la v3 está cubierta.

### 2.3 Qué implica mergear código AGPL (la letra pequeña)
1. **Los ficheros copiados/derivados siguen siendo AGPL-3.0.** No puedes relicenciarlos a GPL. Hay que **conservar sus cabeceras, copyright y atribución** del autor original.
2. **El producto distribuido queda sujeto a AGPL §13** para esa parte: si un usuario *interactúa con esa porción a través de una red*, hay que ofrecerle el código fuente correspondiente. En una app Android que habla por **USB local** no hay "interacción remota a través de una red" sobre el código AGPL, así que el disparador de §13 **normalmente no se activa**; además ya publicáis todo el fuente (GPL), con lo que la obligación está de facto satisfecha. Riesgo práctico bajo, pero **la licencia efectiva del binario deja de ser "GPL pura"**: es "GPL-3.0-or-later con componentes AGPL-3.0". No se puede anunciar como GPL a secas.
3. **`licensee` no lo detecta.** Solo audita *dependencias binarias*; el código mergeado entra como *fuente propia*, no como dependencia. El control real es `checkSpdxHeaders`, que habría que **ampliar para aceptar cabeceras `AGPL-3.0-only`/`AGPL-3.0-or-later`** en los ficheros afectados, y documentar la licencia mixta en `README`, `LICENSE`/`NOTICE`.
4. **Verificar antes de copiar:** leer el `LICENSE` real del repo (no solo el badge lateral), las cabeceras por fichero, un posible `NOTICE`, y si el proyecto exige **CLA/DCO** o firma de commits. Confirmar que no hay código de terceros con licencia distinta dentro de `App`.

### 2.4 Dos rutas
- **Ruta A — Mergear/derivar de `brucedevices/App`.** Más rápida (reutiliza su capa serie y su modelo de comandos). Importa las obligaciones AGPL de §2.3. Recomendado **aislar todo el código AGPL en un módulo propio** (p. ej. `:interact:bruce`) marcado AGPL-3.0, para que el límite de licencia sea explícito y auditable.
- **Ruta B — Reimplementación limpia (clean-room).** El **protocolo y el conjunto de comandos** de la CLI son *hechos/interfaz* y no son objeto de copyright; se pueden reimplementar de forma independiente leyendo la documentación/el firmware **sin copiar código**. Mantiene el repo **GPL puro**, sin §13 ni licencia mixta. Más trabajo, pero el transporte serie es sencillo (ver §4) y el protocolo es texto línea a línea.
### 2.5 Decisión tomada
**D-B01 — Ruta B (clean-room).** Todo el subsistema se reimplementa de forma independiente y queda **GPL-3.0-or-later**, sin ficheros AGPL en el repo. Reglas de trabajo:
- **No copiar código** de `brucedevices/App` ni del firmware. Se pueden leer su documentación y su CLI como *especificación de interfaz* (hechos/protocolo, no copyright), pero la implementación es propia.
- Todos los ficheros nuevos llevan cabecera `SPDX-License-Identifier: GPL-3.0-or-later` (pasa `checkSpdxHeaders` sin cambios de política).
- No se toca el `allowlist` de `licensee` por este subsistema, salvo dependencias nuevas con licencia compatible (p. ej. `usb-serial-for-android`, MIT → ya permitida).
- Se cita a Bruce como proyecto interoperado (atribución de cortesía), sin que ello implique relación de licencia.

---

## 3. Arquitectura y encaje en WGnetAudit

Se añaden módulos coherentes con la convención actual (Kotlin puro donde se pueda, Android solo donde haga falta):

| Módulo (nuevo) | Tipo | Contenido | Licencia |
|---|---|---|---|
| `:device:usbserial` | Android lib | Transporte USB host: enumeración, permisos, apertura/cierre, lectura/escritura como `Flow<ByteArray>`/`suspend`. Envoltura fina sobre la API USB de Android (y, si se usa, la librería de drivers). | GPL-3.0-or-later |
| `:interact:bruce` | Kotlin puro (JVM) | Protocolo Bruce: modelo de comandos, codificador, troceado de líneas, parser de respuestas. **Testeable sin Android.** Implementación propia (clean-room). | GPL-3.0-or-later |
| `:feature:bruce` | Feature Compose | UI: selector de dispositivo, flujo de permiso USB, estado de conexión, terminal, paleta de comandos, ajustes, exportación de sesión. | GPL-3.0-or-later |

Cableado: `:feature:bruce` depende de `:interact:bruce` y `:device:usbserial`; `:app` añade la dependencia y la entrada de navegación. Reutiliza `:core:ui` (tema M3) y el patrón de pantalla de autorización/consentimiento existente.

---

## 4. Capa de transporte (USB serie)

- **Modo host (USB-OTG).** Requiere `<uses-feature android:name="android.hardware.usb.host" android:required="false"/>` (required=false para no bloquear instalación en móviles sin OTG; se degrada con mensaje claro). minSdk 29 es suficiente.
- **Flujo de permiso USB**: `UsbManager`, `ACTION_USB_PERMISSION` con `PendingIntent`, y filtro `android.hardware.usb.action.USB_DEVICE_ATTACHED` + `res/xml/device_filter.xml`.
- **Placa objetivo confirmada (D-B06):** ESP32-S3/C3 con **USB-CDC nativo**, **VID `0x303A` (Espressif) / PID `0x1001`** (`USB\VID_303A&PID_1001`; enumera como dispositivo compuesto CDC-ACM + JTAG). Es el caso más simple: no usa puente UART.
- **Chips a soportar:**
  - **v1 — USB-CDC-ACM nativo** (`303A:1001`). Seleccionar la interfaz de datos CDC del dispositivo compuesto (ignorar la interfaz JTAG).
  - *Futuro (fuera de v1):* puentes UART de placas clásicas — **CP210x** (`0x10C4`), **CH340/CH34x** (`0x1A86`), **FTDI** (`0x0403`). Solo si se usa otra placa.
- **Driver (D-B02): usar `usb-serial-for-android` (mik3y, MIT).** Cubre CDC-ACM nativo y los puentes UART sin escribir drivers. MIT ya está permitido por `licensee`. Se usa su `CdcAcmSerialDriver` para la placa objetivo.
  - **Caveat de build:** la librería se publica en **JitPack**, no en Maven Central. El `settings.gradle.kts` tiene `repositoriesMode = FAIL_ON_PROJECT_REPOS` con solo `google()` y `mavenCentral()`, así que hay que **añadir `maven("https://jitpack.io")`** al `dependencyResolutionManagement` (y declarar la dependencia `com.github.mik3y:usb-serial-for-android` en el catálogo de versiones). Cambio acotado y compatible con la política de licencias.
- **Parámetros**: baudios configurable (por defecto **115200**, el típico de Bruce), 8N1, fin de línea configurable (`\n`, `\r\n`), control de flujo off por defecto.
- **API interna**: `open(device, config): Connection`; `Connection.incoming: Flow<ByteArray>`; `Connection.write(bytes)`; `close()`. Lectura en corrutina dedicada; buffer y *backpressure* controlados.

---

## 5. Capa de protocolo Bruce (`:interact:bruce`)

- **Modelo de línea.** La CLI de Bruce es **orientada a texto, línea a línea**: se envía un comando + fin de línea; el dispositivo responde texto hasta un prompt/EOL. El parser debe trocear por líneas, tolerar *eco* y secuencias de control, y exponer un `Flow<BruceLine>`.
- **Catálogo de comandos.** Modelar como datos: `BruceCommand(id, plantilla, args, descripción, categoría)`. Incluir de inicio los documentados (familia `wire uart|i2c|spi|jtag|cont`) y dejar el catálogo **ampliable por el usuario** (comando libre).
- **Fuente de verdad del set de comandos:** el README público **no** lista el protocolo completo. La gramática se documenta leyendo el firmware/App **como especificación de interfaz** (sin copiar código, D-B01) y se reescribe como catálogo propio. → tarea de diseño **D-B03** (extraer y versionar el catálogo; ojo: el repo del firmware se ha renombrado/movido, el protocolo puede cambiar entre versiones → el catálogo se versiona por versión de firmware).
- **Sin automatización ofensiva:** el módulo transporta comandos que el usuario escribe o elige; no incorpora cadenas de ataque predefinidas.

---

## 6. UI (`:feature:bruce`)

1. **Pantalla de dispositivos**: lista de dispositivos USB detectados, botón conectar, estado (desconectado/permiso/conectado/error), aviso si el móvil no tiene OTG.
2. **Autorización**: pantalla de consentimiento coherente con el patrón de SPEC-001 (el usuario confirma que controla hardware propio).
3. **Terminal**: salida en vivo (monoespaciada, autoscroll, buscable), campo de envío con historial, botón de fin de línea.
4. **Paleta de comandos**: chips/lista por categoría; al tocar, rellena args y envía.
5. **Ajustes**: baudios, fin de línea, autoconectar al enchufar, límite de buffer.
6. **Exportar sesión**: volcar el log a fichero (coherente con la exportación existente de la app).

---

## 7. Hitos

| Hito | Contenido | Resultado verificable |
|---|---|---|
| **MB-0** | Transporte + detección + permiso USB + conectar/desconectar + terminal "eco" crudo | Conectar un Bruce real, escribir y ver respuesta en bruto |
| **MB-1** | Capa de protocolo (`:interact:bruce`): modelo, parser de líneas, catálogo inicial, paleta | Comandos `wire ...` enviados desde la paleta; parser con tests |
| **MB-2** | Feature pulida: ajustes, reconexión, exportación de sesión, accesibilidad | Flujo completo usable y exportable |
| **MB-3** | Réplica de pantalla por serie y selector de modo en el título | Ver y manejar la pantalla del Bruce desde el móvil |
| **MB-4** | Modo interfaz de usuario | Pendiente de definir |

El flasheo queda **fuera de alcance** (D-B05). La réplica de pantalla va por serie, no por WebUI (D-B04).

**Estado MB-0 (2026-11-20):** implementado. Módulos `:device:usbserial` (transporte, `usb-serial-for-android` 3.9.0 vía JitPack, filtro `303A:1001`) y `:feature:bruce` (lista de dispositivos, permiso USB, conectar/desconectar, terminal en bruto con LF/CRLF, eco local y Ctrl+C), con entrada desde el icono USB de la pantalla de inicio. Hasta MB-1 la feature reutiliza `Utf8Chunks`/`AnsiStripper`/`TerminalBuffer` de `:interact:clients` en lugar de `:interact:bruce`. Tests JVM con transporte falso en verde; **queda pendiente la prueba manual con un Bruce real y cable OTG**. Aplazado a MB-2: pantalla de consentimiento (§6.2), ajuste de baudios en la UI (hoy 115200 fijo), reconexión y exportación. **Probado con un Bruce real: correcto.**

**Estado MB-1 (2026-11-20):** implementado. `:interact:bruce` (Kotlin puro): `BruceCommand`/`BruceArg` con tipos (TOKEN, INT, HEX, CHOICE, PATH, TEXT), `BruceCatalog` versionado, `BruceEncoder` (valida tipos, rangos y opcionales; rechaza saltos de línea y caracteres de control para que un argumento no pueda colar otro comando) y `BruceLineSplitter`/`Flow.bruceLines()` (LF, CRLF y CR, retrocesos, línea pendiente para el prompt y detección del eco del dispositivo). La feature ya lo usa: trocea la salida, oculta el eco del dispositivo cuando se muestra lo enviado, y añade la paleta (hoja por categorías y diálogo de argumentos con validación; los comandos que reinician, apagan o borran piden confirmación). Tests JVM en verde.
- **Fuente del catálogo (D-B03):** la wiki pública `wiki.bruce.computer/controlling-device/serial/` (revisión 2026-09-04), leída como interfaz. **Corrección a §1.2/§5:** esa documentación no recoge la familia `wire uart|i2c|spi|jtag|cont`; el catálogo v1 cubre lo documentado (sistema, energía, IR, Sub-GHz, almacenamiento, GPIO/I2C, sonido, BadUSB desde fichero del usuario).
- **Fuera del catálogo v1 por sintaxis no documentada:** `storage rename|copy`, `led`, `screen`, `color`, `js`, `crypto`, `webui`, `loader`. Siempre se pueden escribir a mano.
- **Sin documentar y pendiente de observar en el dispositivo:** texto del prompt y si la CLI hace eco (la detección de eco es tolerante a ambos casos).
- Probado con un Bruce real: correcto.

**Estado MB-2 (2026-11-20):** implementado.
- **Ajustes (§6.5)** guardados en la BD cifrada (`RoomBruceSettings`, clave `bruce:settings`, JSON; se borran con "Borrar todos los datos"): baudios (9600–921600, se aplica en la próxima conexión), fin de línea, mostrar lo enviado, autoconectar al enchufar, límite del búfer (500/2000/5000/10000 líneas). Valores fuera de rango vuelven al defecto.
- **Autorización (§6.2):** diálogo una sola vez antes de la primera conexión ("solo hardware propio"); se recuerda. Ninguna conexión automática ocurre sin ella.
- **Reconexión:** si el dispositivo se desenchufa en mitad de la sesión, se recuerda su VID:PID y se reconecta solo al volver a enchufarlo (también con botón). Desconectar a mano no reconecta.
- **Autoconexión:** con el ajuste activo y la pantalla abierta, conecta con una placa `303A:1001` al enchufarla. Si Android abre la app por el filtro USB, navega directamente a la consola.
- **Exportar sesión (§6.6):** fichero `.txt` vía selector del sistema, con cabecera (versión de la app, fecha, dispositivo, VID:PID, configuración serie, versión del catálogo) y la salida. Disponible también tras desconectar.
- **Terminal (§6.3):** búsqueda que filtra las líneas coincidentes y resalta el texto con contador; historial ↑/↓ de la sesión (solo en memoria, 50 entradas).
- **Catálogo ampliable (§5):** pestaña "Míos" en la paleta; hasta 30 comandos propios (nombre + línea), validados (sin caracteres de control ni nombres repetidos) y guardados.
- **Accesibilidad:** regiones vivas para estado, errores, reconexión y resultado de búsqueda/exportación; encabezados semánticos; descripciones en todos los iconos y en los botones de conectar por dispositivo; interruptores como filas completas pulsables.
- Tests JVM en verde (58 en `:interact:bruce` y `:feature:bruce`). Probado con un Bruce real: correcto.

**Estado MB-3 (2026-11-20):** implementado.
- **Modos (§6):** pulsar el título "Bruce" abre un menú con *Línea de comandos*, *Réplica de pantalla* e *Interfaz de usuario*. El modo vive en memoria; sin conexión se ve siempre la lista de dispositivos.
- **Protocolo de réplica** (documentado como interfaz leyendo el firmware, sin copiar código, D-B01), en `:interact:bruce` (`BruceMirror.kt`):
  - `display dump`: foto completa de la pantalla como texto (`Binary Dump:`, bytes en hexadecimal, `[End of Dump]`); empieza por el tamaño de pantalla.
  - `display start` / `display stop`: el dispositivo envía o deja de enviar cada operación de dibujo como paquete binario por el mismo puerto que el texto de la CLI.
  - Paquete: `0xAA`, longitud total (1 byte, máx. 128), código de operación, campos de 16 bits big-endian (coordenadas con signo, colores RGB565). Operaciones: borrar pantalla, rectángulos, rectángulos redondeados, círculos, elipses, triángulos (contorno/relleno), líneas, líneas rápidas H/V, línea gruesa, arco, píxel, texto (izquierda/centro/derecha, tamaño y colores), imagen de fichero (solo posición) y tamaño de pantalla (código 99).
  - `MirrorDemux` separa texto y paquetes: un `0xAA` solo abre paquete si longitud y código son coherentes. `MirrorScene` guarda lo dibujado desde el último borrado (máx. 4000 operaciones).
  - Navegación: `nav up|down|prev|next|sel|esc|nextpage|prevpage`; *Menú* = `nav sel 500` (pulsación larga).
- **Vista:** lienzo escalado al ancho con la proporción del dispositivo; texto en monoespaciada con celdas de 6×8 por tamaño; las imágenes guardadas en el dispositivo se marcan con un recuadro gris (la app no puede leerlas). Cruceta, OK, Atrás, Menú, Página ±, Actualizar (nuevo volcado). Al entrar en el modo se pide volcado + cambios; al salir, `display stop`. Los comandos de la réplica se ven en el terminal pero no entran en el historial; el volcado pedido por la réplica no ensucia el terminal.
- **Limitaciones conocidas:** el dispositivo no reenvía lo ya dibujado al empezar (por eso se pide volcado); descarta paquetes si su cola se llena (usar Actualizar); el texto en la réplica se trunca a ~50 bytes en placas sin PSRAM; firmwares antiguos sin el comando `display` no replican.
- **MB-4 (modo interfaz):** pantalla reservada, pendiente de definir.
- **Prueba con hardware (2026-11-21):** la réplica funciona de forma errática y el dispositivo se reinicia varias veces. Causa sin determinar; sospecha principal en el firmware (`display dump` con búfer en pila; tarea de envío asíncrono sin exclusión con la CLI). Se añade diagnóstico:
  - **Detección de fallos** (siempre activa): `CrashDetector` reconoce en la salida pánico (Guru Meditation), traza de pila, perro guardián, desbordamiento de pila, montículo corrupto, abort/aserción, brownout, motivo de reinicio (`rst:0x…`) y "Rebooting...", también en la última línea cortada antes del reset. Aviso en pantalla con acceso al panel.
  - **Registro completo** (ajuste, desactivado por defecto): cada byte enviado y recibido y los sucesos de la app con hora al milisegundo, en anillo (50 000 entradas / 4 MB). Se exporta a `.txt` con resumen, fallos y volcado hexadecimal + texto. Tras un corte inesperado, al reconectar envía `info` y `uptime`.
  - **Contadores:** paquetes de réplica, cabeceras 0xAA rechazadas, bytes de texto, volcados pedidos/completos/cortados, desconexiones inesperadas.
  - **Aislamiento:** ajustes para no pedir el volcado al empezar la réplica y para esperar 0,5/1/2 s entre `display dump` y `display start`.
  - **Resultado del primer registro (2026-11-21, 00:24–00:25):** tres pánicos idénticos `Guru Meditation Error: Core 0 panic'ed (LoadProhibited)` cada ~19 s; 3 volcados pedidos y 0 completos (los 3 cortados); justo antes del primer pánico el volcado emite `3FCD6EA0 3FCD6EA0 …` (palabras de 32 bits con forma de dirección de DRAM del ESP32-S3) en lugar de bytes hexadecimales. Los 30 paquetes en directo llegaron bien formados (0 cabeceras rechazadas). Conclusión: **`display dump` cuelga este firmware** (lectura de puntero inválido; las trazas pasan por flash `0x42331f8d`/`0x420da00e` y por una función de ROM `0x400559dd`). La app agravaba el problema: la reconexión automática volvía a pedir el volcado y provocaba un **bucle de reinicios**.
  - **Protección (2026-11-21):** (1) la foto completa al empezar la réplica queda **desactivada por defecto**; (2) si con la réplica activa se detecta un fallo (pánico, traza, perro guardián, desbordamiento, montículo, abort, brownout, "Rebooting...") o se pierde la conexión de forma inesperada, la réplica se **pone en pausa**: al reconectar no se envía nada hasta que el usuario pulse *Reanudar* o *Reanudar sin volcado* (este último desactiva la foto completa), o vuelva a elegir el modo. Pendiente: abrir incidencia en el repositorio de Bruce con versión (`info`), pasos y trazas.
  - **Segundo registro (2026-11-21, 00:39, registro completo, sin volcado):** `display start` por sí solo provoca el mismo pánico (LoadProhibited, núcleo 0) unos 60 ms después de `Display: Started async serial`, 3 de 3 veces; `EXCVADDR 0x0000ff00` y luego `0x8037…/0x8038…`; el marco `0x420da00e` aparece en todas las trazas de ambos comandos. El reinicio no corta el USB (la app sigue conectada). Un `display start` enviado durante el arranque se ejecuta al iniciarse la CLI (~8,6 s) y vuelve a colgarlo. Conclusión: **la réplica por serie no funciona con este firmware** (ELF SHA256 `74d541f19…`); ambos comandos pasan por el registrador de pantalla del firmware. `nav` funciona.
  - **Mitigación adicional:** *Actualizar* pide confirmación cuando la foto completa está desactivada. Borrador de incidencia para el repositorio de Bruce en [docs/bruce-issue-serial-mirror-crash.md](../docs/bruce-issue-serial-mirror-crash.md) (falta la salida de `info` y el modelo de placa).
  - Procedimiento recomendado en paralelo: reproducir con un monitor serie en PC enviando `display dump`, `display start` y `nav …` a mano; si se reinicia también allí, el fallo es del firmware (para decodificar la traza hace falta el `.elf` de esa versión).
- Tests JVM en verde (76 en total). Pendiente: prueba de la réplica con hardware.

---

## 8. Pruebas

- **`:interact:bruce`**: unit tests del parser de líneas y del catálogo con un transporte *fake* (sin hardware). Es Kotlin puro → entra en `./gradlew test`.
- **`:device:usbserial`**: tests instrumentados mínimos; la ruta USB real **requiere hardware** (un Bruce + cable OTG) → prueba manual documentada, como D-38/D-40 de SPEC-001.
- **Licencia/CI**: `checkSpdxHeaders` debe pasar con las cabeceras elegidas en D-B01; si se mergea AGPL, añadir la comprobación de que el módulo AGPL conserva su cabecera y atribución.

---

## 9. Riesgos

| Riesgo | Mitigación |
|---|---|
| **Contaminación AGPL** al reimplementar (copiar código sin querer) | Clean-room (D-B01): leer solo la interfaz, no pegar código; revisar cabeceras SPDX en cada PR |
| **Variedad de puentes USB** (CP210x/CH34x/FTDI/CDC) | Usar `usb-serial-for-android` (D-B02) |
| **Móviles sin OTG** | `required=false` + degradación con mensaje |
| **Protocolo no documentado / firmware móvil** (repo renombrado) | Catálogo versionado por versión de firmware (D-B03) |
| **Herramienta ofensiva** → percepción/distribución | App como consola, sin payloads; distribución por APK propio (ya es el caso en SPEC-001) |
| **Fragilidad del hardware/cable** | Manejo de errores y reconexión; no bloquear la UI |

---

## 10. Decisiones pendientes (resumen)

| ID | Decisión | Estado / Bloquea |
|---|---|---|
| **D-B01** | Estrategia de reutilización y licencia | ✅ **Resuelta: Ruta B (clean-room), GPL-3.0-or-later** |
| **D-B04** | ¿Incluir *screen mirror*? | ✅ **Revisada (2026-11-20): sí, por serie (USB), no por WebUI** |
| **D-B06** | Placa Bruce objetivo / VID/PID | ✅ **Resuelta: ESP32-S3/C3 USB nativo, `303A:1001` (CDC-ACM)** |
| **D-B02** | Driver USB serie | ✅ **Resuelta: `usb-serial-for-android` (MIT); requiere añadir repo JitPack** |
| **D-B03** | Extraer y versionar el catálogo de comandos (como interfaz, sin copiar código) | ✅ **Resuelta (v1): catálogo `wiki-2026-09-04` desde la wiki pública de la CLI serie; se amplía por versión de firmware** |
| **D-B05** | ¿Flasheo por serie en alcance? | ✅ **Resuelta: no, fuera de alcance** |

---

### Anexo — Fuentes verificadas (2026-11-20)
- `github.com/brucedevices/App` — existe; badge **AGPL-3.0**; "companion app" para flashear, ejecutar comandos serie y *screen mirror* (este último vía WebUI/red). Kotlin/Gradle, Android + desktop. *Conviene abrir el `LICENSE` real y las cabeceras antes de copiar.*
- `BruceDevices/firmware` (antes `pr3y/Bruce`) — **AGPL-3.0**; firmware ofensivo ESP32; expone **CLI por serie** (`wire uart|i2c|spi|jtag|cont ...`). El set completo de comandos no está en el README.
- Compatibilidad GPLv3 ↔ AGPLv3: cláusula §13 de la GPLv3 (combinación permitida; aplica AGPL §13 a la combinación).
