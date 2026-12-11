# SPEC-001 — WGnetAudit: auditoría de seguridad de redes Wi-Fi domésticas para Android

| Campo | Valor |
|---|---|
| Estado | v1.10 en curso: M0–M10 y M12–M16 implementados, M17 (ejecución remota de administración) en desarrollo |
| Fecha | 2026-11-15 |
| Metodología | Spec Driven Development: este documento es la fuente de verdad; todo cambio de comportamiento empieza aquí |
| Nombre de la app | **WGnetAudit** |
| Application ID / paquete | `com.wgnetaudit.app` (los ID de Android van en minúsculas; el nombre visible conserva las mayúsculas) |
| Distribución | APK propio firmado (sin Google Play ni F-Droid en v1) |
| Licencia | **GPL-3.0-or-later** (D-03) |

---

## 1. Visión y alcance

### 1.1 Problema
Las personas muy conscientes de la seguridad de su red doméstica no tienen una herramienta en el móvil que responda, sin tener que saber de redes: *¿qué hay conectado a mi Wi-Fi, qué expone cada dispositivo y cuál de esas cosas es peligrosa?* Herramientas como Nmap resuelven esto en escritorio, pero exigen conocimientos técnicos y un portátil.

### 1.2 Objetivo
Una app Android nativa (APK) que, desde la red Wi-Fi a la que está conectado el teléfono:

1. Evalúa la **configuración de la propia Wi-Fi** (cifrado, WPS, router).
2. **Descubre los hosts vivos** de la subred (ICMP ping scan, TCP ping scan y descubrimiento pasivo/multicast).
3. **Escanea puertos** TCP (y un conjunto pequeño de UDP).
4. Hace **fingerprinting de servicios** (producto y versión).
5. **Consulta bases de datos públicas de vulnerabilidades** (NVD, CISA KEV, EPSS) para los servicios detectados.
6. Presenta **hallazgos priorizados y comprensibles**, con recomendaciones y un informe exportable.

Esencialmente, "un Nmap para Android" con una capa de interpretación para usuarios no expertos.

### 1.3 Usuarios objetivo
| Perfil | Necesidad | Implicación de diseño |
|---|---|---|
| **P1 — Usuario doméstico preocupado** (principal) | Saber si su red es segura y qué hacer | Modo "Auditoría rápida" de un toque, lenguaje llano, recomendaciones accionables |
| **P2 — Usuario avanzado / entusiasta** | Control sobre el escaneo, datos crudos | Modo "Experto": rangos, puertos, perfiles de timing, banners, exportación JSON |

### 1.4 Fuera de alcance (v1)
- Pruebas de credenciales (fuerza bruta, credenciales por defecto). Es intrusivo y legalmente sensible. Se puede reconsiderar en v2 como opción explícita.
- Explotación de vulnerabilidades.
- Escaneo de redes que no sean la LAN local (Internet, IPs públicas).
- Ataques a la capa Wi-Fi (deauth, captura de handshakes, cracking WPA). Además requieren modo monitor, que Android no ofrece sin root.
- Funciones que requieran **root**. La app debe funcionar completa en un dispositivo sin root.
- SYN scan, escaneo de SO por pila TCP/IP (estilo `nmap -O`): requieren sockets raw (ver §3).

---

## 2. Principios y restricciones éticas/legales

| ID | Requisito |
|---|---|
| **ETH-01** | Por defecto la app **solo escanea rangos privados** (RFC 1918: 10/8, 172.16/12, 192.168/16; RFC 6598 100.64/10; link-local 169.254/16; IPv6 ULA/link-local) **y solo la subred a la que está conectado el dispositivo**. |
| **ETH-02** | Antes del primer escaneo de cada red (identificada por BSSID del gateway + SSID), el usuario debe confirmar que **es su red o tiene autorización** para auditarla. La confirmación queda registrada (fecha, red) en local. |
| **ETH-03** | El modo Experto permite rangos manuales, pero sigue bloqueando IPs públicas en v1. |
| **ETH-04** | No se envía a servicios externos ningún dato que identifique la red o los dispositivos del usuario (IPs internas, MACs, SSID, hostnames). A las APIs de vulnerabilidades solo se envían identificadores de producto (CPE / nombre+versión) o CVE IDs. |
| **ETH-05** | Sin telemetría ni analítica de terceros. Todo el inventario se guarda cifrado en el dispositivo. |
| **ETH-06** | Aviso legal visible en onboarding: escanear redes ajenas sin permiso puede ser ilegal. |

---

## 3. Restricciones de la plataforma Android (determinan el diseño)

Estas limitaciones son la razón de varias decisiones técnicas. Cualquier funcionalidad que las contradiga debe revisarse antes de implementarse.

| ID | Restricción | Consecuencia en el diseño |
|---|---|---|
| **PLT-01** | Sin root no hay sockets raw (`SOCK_RAW`). | No hay SYN scan, ni ARP scan activo, ni fingerprinting de SO por pila TCP. El escaneo de puertos es **TCP connect**. |
| **PLT-02** | El kernel de Android permite **ping sockets no privilegiados** (`SOCK_DGRAM` + `IPPROTO_ICMP`), accesibles desde Kotlin con `android.system.Os.socket()`. | ICMP Echo se implementa en Kotlin puro con ping sockets. Fallbacks: ejecutar `/system/bin/ping`, y por último `InetAddress.isReachable()`. Ver §6.2. |
| **PLT-03** | Desde Android 10 (targetSdk ≥ 29) las apps no pueden leer `/proc/net/arp`, y el acceso a la tabla de vecinos por netlink está restringido en versiones recientes. | **No se puede depender de las direcciones MAC** de los vecinos. El fabricante se deduce de mDNS, SSDP/UPnP, NetBIOS, banners y certificados TLS. Lectura de ARP solo como intento oportunista, nunca como requisito. |
| **PLT-04** | Aleatorización de MAC en móviles modernos. | Incluso con MAC disponible, el OUI no es fiable para teléfonos. La identidad de un host se basa en una huella compuesta (§7.3). |
| **PLT-05** | Leer SSID/BSSID exige `ACCESS_FINE_LOCATION` con la ubicación activa; en Android 13+ los resultados de escaneo Wi-Fi usan `NEARBY_WIFI_DEVICES`. | Flujo de permisos explicado en lenguaje claro. Si se deniegan, la app funciona sin datos de la Wi-Fi (solo LAN). |
| **PLT-06** | Desde Android 10 una app no puede conectar el sistema a una Wi-Fi arbitraria. Solo `WifiNetworkSpecifier` (red ligada a la app, requiere confirmación del usuario) o sugerencias. | **Modo por defecto: auditar la red a la que el usuario ya está conectado.** Conexión desde la app con `WifiNetworkSpecifier` + `bindProcessToNetwork` como función secundaria (ver FR-NET-03). |
| **PLT-07** | `WifiManager.startScan()` está limitado (4 escaneos cada 2 min en primer plano). | Los escaneos Wi-Fi se cachean; nunca en bucle. |
| **PLT-08** | Recibir multicast (mDNS, SSDP) exige `WifiManager.MulticastLock`. | Se adquiere solo durante la fase de descubrimiento y se libera siempre (`finally`). |
| **PLT-09** | Los escaneos largos en segundo plano requieren Foreground Service con tipo declarado (Android 14+), con límites de tiempo para `dataSync` (Android 15+). | Escaneos en primer plano por defecto; escaneos largos en un FGS `dataSync` con notificación de progreso y cancelación. Duración objetivo muy por debajo del límite. |
| **PLT-10** | Los fabricantes (OEM) matan procesos en segundo plano de forma agresiva. | El escaneo es reanudable: el progreso se persiste por fases (§9.4). |

---

## 4. Requisitos funcionales

Formato: cada requisito tiene ID, prioridad (**M** = MVP, **S** = debería en v1, **C** = podría/v2) y criterios de aceptación (CA) en formato Dado/Cuando/Entonces cuando aplica.

### 4.1 Red y conexión (FR-NET)

**FR-NET-01 (M) — Detectar la red actual.** La app obtiene de `ConnectivityManager`/`LinkProperties`: interfaz, IPv4/prefijo, gateway, servidores DNS, IPv6 si hay; y de `WifiManager`: SSID, BSSID, frecuencia/banda, estándar Wi-Fi, RSSI.
- CA: Dado un móvil conectado a una Wi-Fi 192.168.1.0/24, cuando abro la app, entonces veo SSID, mi IP, gateway, máscara y DNS en menos de 1 s.
- CA: Dado que no hay Wi-Fi activa, entonces la app muestra un estado vacío que explica que hay que conectarse a una Wi-Fi y no permite escanear.

**FR-NET-02 (M) — Bloquear redes no apropiadas.** Si la red activa es móvil (celular) o VPN, el escaneo se deshabilita con explicación. Si la Wi-Fi es una subred mayor que /22 (más de 1024 hosts), se avisa y se propone limitar el rango: por defecto se escanea la /24 del teléfono y, desde el aviso, el usuario abre un **selector de segmentos** con un deslizador doble para elegir un tramo contiguo de segmentos /24 de la subred (máximo 16, es decir 4096 direcciones). La elección vale para esa subred mientras la app está abierta. Si la red está marcada como de pago por uso, se avisa de que las consultas a bases de datos externas consumen datos (no bloquea).

**FR-NET-03 (C) — Conectar a una red desde la app.** Mediante `WifiNetworkSpecifier`, el usuario selecciona una red de la lista de escaneo e introduce la contraseña en el diálogo del sistema; la app vincula su proceso a esa red durante la auditoría.

**FR-NET-04 (S) — Monitorizar cambios de red.** Si la red cambia o se pierde durante un escaneo, el escaneo se pausa y se informa al usuario.

### 4.2 Auditoría de la Wi-Fi y del router (FR-WIFI)

**FR-WIFI-01 (M) — Análisis de cifrado** a partir de `ScanResult.capabilities` / `WifiInfo.currentSecurityType` (API 31+):

| Detectado | Severidad |
|---|---|
| Red abierta (sin cifrado), OWE excluido | Crítica |
| WEP | Crítica |
| WPA (v1) o TKIP | Alta |
| WPA2-PSK solo con CCMP | Informativa (aceptable) |
| Modo de transición WPA2/WPA3 | Baja (recomendar WPA3 solo si todos los dispositivos lo soportan) |
| WPA3-SAE / WPA3-Enterprise | Correcta |

**FR-WIFI-02 (M) — WPS.** Si `capabilities` contiene `[WPS]` → hallazgo de severidad Media (ataques al PIN WPS) con recomendación de desactivarlo.

**FR-WIFI-03 (S) — Redes gemelas / evil twin.** Detectar en el escaneo Wi-Fi otros BSSID con el mismo SSID y distinta seguridad, o un BSSID de fabricante distinto al habitual (comparando con la línea base de esa red).

**FR-WIFI-04 (S) — Router (gateway):**
- Interfaz de administración expuesta por HTTP sin TLS en la LAN → Media.
- Certificado TLS de la interfaz de administración caducado o autofirmado → Informativa/Baja.
- UPnP IGD expuesto (SSDP responde `InternetGatewayDevice`) → Media (permite que cualquier dispositivo abra puertos hacia Internet).
- Telnet/FTP abiertos en el gateway → Alta.
- Fabricante/modelo del router (de SSDP/UPnP, HTTP, TLS) → para alimentar la búsqueda de CVEs.

**FR-WIFI-05 (S) — DNS.** Comprobar que los DNS asignados por DHCP son el gateway o resolutores conocidos. Si la red entrega un DNS externo desconocido → Informativa ("verifica que lo configuraste tú"; posible secuestro de DNS del router).

**FR-WIFI-06 (C) — Aislamiento de clientes.** Al terminar un escaneo conectado por Wi-Fi, si no ha respondido ningún equipo aparte de la puerta de enlace y el propio teléfono por ningún método (ICMP, TCP, mDNS, SSDP, NetBIOS), en una subred con sitio para más equipos, se genera la nota **WIFI-ISOLATION** (Informativa, confianza baja). Desde el teléfono no se puede distinguir un punto de acceso con aislamiento de clientes de una red sin más equipos encendidos, y el texto lo dice.

**FR-WIFI-07 (S) — Redes Wi-Fi cercanas.** Desde la tarjeta Wi-Fi del inicio (y desde la barra superior, aunque no haya Wi-Fi conectada) se abre una pantalla con las redes del escaneo Wi-Fi del sistema:
1. **Escaneo:** al entrar se muestran los resultados en caché y el botón *Actualizar* pide un escaneo nuevo (`WifiManager.startScan`). Si el sistema lo rechaza por el límite de PLT-07, se avisa y se siguen mostrando los resultados en caché. Nunca se escanea en bucle.
2. **Lista:** una fila por SSID (las redes ocultas, una por BSSID), con la señal del punto de acceso más fuerte, las bandas, la seguridad (FR-WIFI-01), WPS y el número de puntos de acceso. Primero la red conectada, después las guardadas y el resto por señal.
3. **Colores:** las redes **abiertas** (sin cifrado) y las **WEP** se muestran en el color de error; las **guardadas en el teléfono** y la **conectada**, en el color principal, con una etiqueta de texto (el color nunca es la única pista, FR-UX). Una leyenda explica los colores.
4. **Redes guardadas:** desde Android 10 las apps normales no pueden leer la lista de redes guardadas (`getConfiguredNetworks` devuelve una lista vacía). Se marcan como guardadas la red conectada, las que devuelva el sistema si las da y las que el usuario guarde desde la app en esta sesión. La pantalla explica esta limitación.
5. **Conectar:** Android no permite que una app cambie de red sin el usuario (D-50).
   - Red guardada: abre el panel Wi-Fi del sistema (`Settings.Panel.ACTION_WIFI`) para conectar con un toque.
   - Red abierta, WPA2/WPA3 personal u OWE (API 30+): propone la red al sistema con `Settings.ACTION_WIFI_ADD_NETWORKS`. El sistema pide confirmación, la guarda y puede conectarse. Para redes con contraseña, la app pide la contraseña en un diálogo; se pasa al sistema y no se guarda ni se registra en la app.
   - WEP, empresarial o API 29: abre el panel Wi-Fi del sistema.
   - Al conectarse a una red abierta se avisa de que el tráfico no va cifrado.

**FR-WIFI-08 (S) — Mapa de canales.** Segunda pestaña de la pantalla de redes cercanas, con los mismos resultados del escaneo:
1. **Canal** de cada punto de acceso a partir de su frecuencia (2,4 GHz: canales 1–14; 5 GHz: 36–177). La banda de 6 GHz no
   se muestra: tiene canales de sobra.
2. **Ocupación** de cada canal: suma de los puntos de acceso con un peso por señal, de 0,1 (−100 dBm) a 1 (−30 dBm o más). En
   2,4 GHz un punto de acceso ocupa también los canales vecinos con peso `1 − distancia/5` (un canal de 20 MHz solapa con los
   cuatro de cada lado); en 5 GHz solo el suyo, porque el ancho del canal no se conoce.
3. **Recomendación:** en 2,4 GHz, el menos ocupado de 1, 6 y 11 (los únicos que no solapan entre sí); en 5 GHz, el menos ocupado
   de los que no son DFS (36–48 y 149–165). Los puntos de acceso de la red conectada no cuentan, porque son los que se van a mover.
   Se indica el canal actual de la red conectada y, si ya es el recomendado o la mejora es pequeña (menos de 0,3), que no hace
   falta cambiarlo (D-55).
4. Barras horizontales por canal con el número de redes; el canal actual y el recomendado se resaltan. El cambio de canal se hace
   en el router: la app solo lo indica.

### 4.3 Descubrimiento de hosts (FR-DISC)

**FR-DISC-01 (M) — ICMP ping scan.** Envío de ICMP Echo Request a cada IP del rango con concurrencia y timeout configurables (§6.2).
- CA: En una /24 con 10 hosts que responden a ping, con perfil Normal, la fase ICMP termina en ≤ 15 s y detecta los 10.

**FR-DISC-02 (M) — TCP ping scan.** Para hosts que no responden a ICMP: intento de `connect()` a un conjunto de puertos sonda (por defecto 80, 443, 22, 445, 139, 8080, 62078; lista configurable). Un host está **vivo** si el connect tiene éxito **o** devuelve `ECONNREFUSED` (RST), ya que ambos prueban que hay pila TCP respondiendo.
- CA: Un host con firewall que bloquea ICMP pero tiene el 443 abierto o cerrado-con-RST se marca vivo con método `TCP_PING`.

**FR-DISC-03 (M) — Descubrimiento pasivo/multicast** (en paralelo con lo anterior):
- **mDNS/DNS-SD** (`_services._dns-sd._udp.local` y tipos comunes: `_http`, `_ipp`, `_airplay`, `_googlecast`, `_hap`, `_smb`, `_ssh`, `_raop`, `_spotify-connect`…). Aporta hostname, modelo (registros TXT) y servicios.
- **SSDP/UPnP** (M-SEARCH `ssdp:all`) + descarga del XML de descripción del dispositivo: fabricante, modelo, número de versión de firmware.
- **NetBIOS Name Service** (UDP 137, consulta de nodo) → nombre de equipo y grupo de trabajo.
- **Resolución DNS inversa (PTR)** contra el DNS del gateway.
- **LLMNR** (S).

**FR-DISC-04 (M) — Resultado de host.** Cada host vivo registra: IP(s), métodos por los que se detectó, RTT, hostname(s) con su fuente, fabricante/modelo con su fuente y confianza, tipo de dispositivo inferido (router, móvil, PC, impresora, TV, cámara, altavoz, IoT, NAS, desconocido).

**FR-DISC-05 (M) — Identificación del propio dispositivo y del gateway** en la lista.

**FR-DISC-06 (S) — Inventario y dispositivos nuevos.** Por red, la app guarda una línea base de dispositivos. En cada escaneo marca dispositivos **nuevos**, **desaparecidos** y **cambiados** (nuevos puertos abiertos). El usuario puede poner nombre y marcar un dispositivo como "conocido/de confianza".

**FR-DISC-07 (v2, fuera de v1 por D-04) — Escaneo periódico** programado con WorkManager (p. ej. diario, solo con Wi-Fi de casa y cargando) con notificación si aparece un dispositivo nuevo o un hallazgo nuevo de severidad ≥ Alta.

### 4.4 Escaneo de puertos (FR-PORT)

**FR-PORT-01 (M) — TCP connect scan** contra los hosts vivos. Estados por puerto:

| Estado | Condición |
|---|---|
| `OPEN` | `connect()` completa |
| `CLOSED` | `ECONNREFUSED` |
| `FILTERED` | Timeout sin respuesta |
| `UNREACHABLE` | `EHOSTUNREACH` / `ENETUNREACH` |

**FR-PORT-02 (M) — Listas de puertos:**
- *Rápido*: top ~100 puertos relevantes en redes domésticas (lista propia curada, ver §11).
- *Estándar*: top ~1000.
- *Completo*: 1–65535 (solo modo Experto, aviso de duración).
- *Personalizado*: rangos y listas (`22,80,443,8000-8100`).

**FR-PORT-03 (S) — UDP limitado.** Solo sondas específicas por protocolo para puertos donde una respuesta es inequívoca: DNS 53, NTP 123, NetBIOS 137, SNMP 161 (ver FR-PORT-06), SSDP 1900, mDNS 5353, WS-Discovery 3702. Sin respuesta = `OPEN|FILTERED` (no se puede distinguir sin ICMP port unreachable, que no es legible sin root).

**FR-PORT-06 (M) — Comprobación SNMP `public` (activada por defecto, D-05).** Envío de un único `GetRequest` SNMPv1 y v2c con community `public` para el OID `sysDescr.0` (1.3.6.1.2.1.1.1.0) a cada host vivo y al gateway.
- Solo lectura de ese OID: nunca `SetRequest`, ni `GetBulk`/walk, ni otras communities.
- Se puede desactivar en Ajustes. El perfil Sigiloso la mantiene activa (es un único paquete por host y versión).
- Si responde: hallazgo `SVC-SNMP-PUBLIC` y el contenido de `sysDescr` alimenta el fingerprinting (FR-FP-04).
- CA: Dado un host con snmpd y community `public` habilitada, cuando se escanea con la configuración por defecto, entonces aparece el hallazgo `SVC-SNMP-PUBLIC` con el `sysDescr` como evidencia.
- CA: Dado que el usuario desactiva la opción, entonces no se envía ningún paquete a UDP 161.

**FR-PORT-04 (M) — Perfiles de timing** (análogos a `-T` de Nmap):

| Perfil | Concurrencia global | Por host | Timeout connect | Reintentos |
|---|---|---|---|---|
| Sigiloso | 16 | 2 | 1500 ms | 1 |
| Normal (defecto) | 128 | 16 | 800 ms | 1 |
| Agresivo | 384 | 64 | 400 ms | 0 |

Además, **timeout adaptativo** por host: tras las primeras respuestas se ajusta a `max(minTimeout, srtt + 4·rttvar)` (estilo RFC 6298).

**FR-PORT-05 (M) — Cancelación y progreso.** Todo escaneo es cancelable al instante (cancelación cooperativa de corrutinas) y emite progreso (hosts/puertos procesados, ETA).

**FR-PORT-07 (S) — Resumen por fase.** En la lista de fases del escaneo, cada fase terminada muestra una cifra en lugar de "Hecho":

| Fase | Cifra |
|---|---|
| Ping (ICMP) | Dispositivos encontrados (sin contar el teléfono) |
| Ping TCP | Dispositivos nuevos que añade la fase |
| Nombres | Dispositivos con nombre |
| Puertos TCP | Puertos TCP abiertos |
| Servicios UDP | Servicios UDP que respondieron |
| Identificación de servicios | Servicios identificados |
| Comprobaciones de configuración | Dispositivos con resultados |
| Vulnerabilidades conocidas | Vulnerabilidades que afectan a la versión detectada |

La cifra se fija al terminar la fase. Una fase saltada (reanudación o comprobaciones desactivadas) muestra "Omitida".

### 4.5 Fingerprinting de servicios (FR-FP)

**FR-FP-01 (M) — Pipeline por puerto abierto**, de menos a más intrusivo; se detiene en cuanto hay una identificación con confianza ≥ alta:

1. **Mapa puerto→servicio** (IANA) → hipótesis inicial, confianza baja.
2. **Banner pasivo**: conectar y leer hasta N bytes / T ms (SSH, FTP, SMTP, POP3, IMAP, Telnet, MySQL, VNC `RFB`, etc.).
3. **Sondas activas** según hipótesis y orden de probabilidad: HTTP (`GET /` con `Host`, lectura de `Server`, `X-Powered-By`, `<title>`, favicon hash), detección de TLS (ClientHello) y luego HTTP sobre TLS, RTSP `OPTIONS`, SMB2 `NEGOTIATE`, Redis `PING`/`INFO server`, MQTT `CONNECT`, IPP, DNS `version.bind` (CHAOS), etc.
4. **Matching** de las respuestas contra la base de firmas (§7.4) mediante expresiones regulares con capturas de producto, versión, info, SO y **plantilla CPE**.

**FR-FP-02 (M) — Análisis TLS** en servicios con TLS: versión negociada, certificado (CN/SAN, emisor, validez, autofirmado, tamaño de clave, algoritmo de firma). Detección de soporte de **TLS 1.0/1.1** construyendo el ClientHello manualmente sobre un socket TCP (no depender de Conscrypt, que tiene versiones antiguas deshabilitadas).

**FR-FP-03 (M) — Resultado de fingerprint** por servicio: `service` (http, ssh…), `product`, `version`, `extraInfo`, `cpe[]`, `confidence` (LOW/MEDIUM/HIGH), `evidence` (banner/respuesta recortada a 2 KB, para modo Experto).

**FR-FP-04 (S) — Inferencia de tipo de dispositivo y SO** combinando: servicios mDNS, UPnP `deviceType`, banners (p. ej. `OpenSSH ... Ubuntu`), puertos característicos (62078 → iOS; 9100/631 → impresora; 554 → cámara/NVR; 8008/8009 → Chromecast).

**FR-FP-05 (M) — Límites de seguridad de las sondas**: ninguna sonda envía payloads destructivos, autenticaciones ni comandos que cambien estado. Toda sonda nueva debe declarar en la base de firmas `intrusiveness: none|low` y solo se aceptan esos dos valores en v1.

### 4.6 Vulnerabilidades (FR-VULN)

**FR-VULN-01 (M) — Correlación CPE → CVE.** Para cada servicio con CPE de confianza ≥ media:
- Consulta a **NVD API 2.0** (`/rest/json/cves/2.0?cpeName=...` o `virtualMatchString=...` para versiones) obteniendo CVE ID, descripción, CVSS v3.1/v4.0 (base score, vector), CWE, referencias, fechas.
- Enriquecimiento con **CISA KEV** (catálogo de vulnerabilidades explotadas activamente; descarga del JSON completo, cacheado) y **FIRST EPSS** (probabilidad de explotación).
- Si solo hay producto sin versión, no se listan CVEs como confirmados: se muestra "versión no identificada; N CVEs conocidos para este producto" como informativo.

**FR-VULN-02 (M) — Resolución de CPE.** Si la firma no da CPE exacto, búsqueda en el diccionario CPE de NVD (`/rest/json/cpes/2.0?keywordSearch=`) con heurística de normalización (vendor/product). Las correspondencias resueltas se cachean y se pueden corregir manualmente en modo Experto.

**FR-VULN-03 (M) — Caché y modo offline.** Respuestas de NVD cacheadas en Room con TTL de 7 días; KEV con TTL de 24 h; EPSS con TTL de 24 h. Sin conexión a Internet, la app usa la caché y lo indica ("datos de vulnerabilidades de hace X días").

**FR-VULN-04 (M) — Límites de tasa.** NVD sin API key: 5 peticiones / 30 s ventana deslizante; con key: 50 / 30 s. Cliente con *token bucket*, cola priorizada (gateway y servicios expuestos primero), reintentos con backoff exponencial ante 403/429/503. El usuario puede introducir **su propia API key de NVD** (guardada en Android Keystore / EncryptedSharedPreferences).

**FR-VULN-05 (S) — Confianza del hallazgo de vulnerabilidad**: `CONFIRMED_VERSION` (versión exacta dentro del rango afectado), `PROBABLE` (versión parcial, p. ej. solo major.minor), `PRODUCT_ONLY`. Advertir de falsos positivos por *backports* de distribuciones (p. ej. OpenSSH de Debian/Ubuntu con parches).

**FR-VULN-06 (C) — Fuentes adicionales**: OSV.dev (útil para paquetes, limitado para firmware), avisos de fabricantes de routers. Requiere evaluación previa.

### 4.7 Motor de hallazgos y puntuación (FR-RISK)

**FR-RISK-01 (M) — Hallazgos (Findings)** generados por reglas declarativas sobre el modelo de datos. Catálogo inicial mínimo:

| ID regla | Condición | Severidad |
|---|---|---|
| WIFI-OPEN / WIFI-WEP / WIFI-WPA1-TKIP / WIFI-WPS | ver FR-WIFI | Crít./Crít./Alta/Media |
| SVC-TELNET | Puerto 23 abierto | Alta |
| SVC-FTP | FTP abierto (y si permite login anónimo: no se prueba en v1, solo se recomienda verificar) | Media |
| SVC-SMBv1 | SMB2 NEGOTIATE indica soporte de dialecto SMB1 o respuesta SMB1 | Alta |
| SVC-SMB-EXPOSED | 445/139 abiertos | Baja (Informativa en NAS conocido) |
| SVC-RDP / SVC-VNC | 3389 / 5900 abiertos | Media |
| SVC-VNC-NOAUTH | RFB anuncia security type "None" (1) en el handshake | Crítica |
| SVC-UPNP-IGD | UPnP IGD expuesto | Media |
| SVC-HTTP-ADMIN | Interfaz de administración sin TLS | Media |
| SVC-DB-EXPOSED | MySQL/PostgreSQL/Redis/MongoDB/Elasticsearch accesibles | Alta |
| SVC-REDIS-NOAUTH | `PING` responde `PONG` sin autenticación | Crítica |
| SVC-MQTT-NOAUTH | CONNECT sin credenciales aceptado (CONNACK 0) | Alta |
| SVC-RTSP | 554 abierto (cámaras) | Media |
| SVC-SNMP-PUBLIC | SNMP responde con community `public` (FR-PORT-06) | Media (Alta si es el gateway) |
| TLS-OLD | Soporta TLS 1.0/1.1 | Baja |
| TLS-CERT | Certificado caducado / clave < 2048 bits RSA / firma SHA-1 | Baja |
| VULN-KEV | CVE presente en CISA KEV | Crítica |
| VULN-CVSS | CVE con CVSS ≥ 9 / ≥ 7 / ≥ 4 | Crít./Alta/Media |
| INV-NEW-DEVICE | Dispositivo nuevo no marcado como conocido | Informativa (Media si expone servicios de riesgo) |
| UPNP-PORT-EXPOSED | El router tiene una redirección UPnP activa a un puerto delicado (FR-INT-16) | Alta |
| UPNP-MAPPINGS | El router tiene otras redirecciones UPnP activas | Baja (Media si alguna es permanente) |
| IOT-SHELLY-NOAUTH | Shelly con la autenticación desactivada | Alta |
| IOT-ESPHOME-PLAIN | API nativa de ESPHome sin cifrado | Media |
| CAM-ONVIF-OPEN | ONVIF entrega la información del dispositivo sin credenciales | Media |
| NETBIOS-USERS | NetBIOS anuncia usuarios con sesión iniciada | Baja |
| CAST-INFO | Dispositivo Cast que expone el nombre de la red Wi-Fi | Informativa |
| WIFI-ISOLATION | Wi-Fi sin más equipos visibles que la puerta de enlace: posible aislamiento de clientes (FR-WIFI-06) | Informativa |
| PRN-IPP-PLAIN | La impresora solo ofrece IPP sin cifrar (FR-INT-18) | Baja |
| DNS-NO-REBIND | El DNS del router devuelve IPs privadas para nombres públicos: sin protección contra DNS rebinding (FR-INT-19) | Media |
| DNS-NO-DNSSEC | El DNS del router resuelve dominios con firma DNSSEC rota: no valida (FR-INT-19) | Baja |
| NFS-EXPORT-WORLD | Recurso NFS exportado a cualquier equipo (`*`, sin lista de clientes o `0.0.0.0/0`) (FR-INT-20) | Alta |
| NFS-EXPORTS | Recursos NFS exportados con lista de clientes (FR-INT-20) | Baja |

Nota: las comprobaciones "NOAUTH" se limitan al handshake o a un comando de solo lectura sin credenciales; ninguna intenta autenticarse.

**FR-RISK-02 (M) — Cada hallazgo incluye**: título claro, explicación en lenguaje llano ("qué significa"), impacto ("qué podría hacer un atacante"), **pasos de remediación** concretos, referencias (CVE, CWE, enlaces), evidencia técnica, host/puerto afectado.

**FR-RISK-03 (M) — Puntuación de red** 0–100 y calificación A–F. Fórmula inicial (calibrable):
`score = 100 − min(100, Σ peso(severidad) · factor(confianza))` con pesos Crítica 40, Alta 20, Media 8, Baja 2, Info 0, y factor de confianza 1.0 / 0.6 / 0.3. Un solo hallazgo Crítico limita la nota máxima a D.

**FR-RISK-04 (S) — Aceptar riesgo**: el usuario puede marcar un hallazgo como "aceptado" con motivo; deja de contar en la puntuación pero sigue visible.

### 4.8 Informes (FR-REP)

**FR-REP-01 (M)** — Historial de escaneos por red con comparación entre dos escaneos (diff de hosts, puertos y hallazgos).
**FR-REP-02 (S)** — Exportar informe **PDF** (resumen ejecutivo + detalle) y **JSON** (esquema versionado, §7.6) mediante el selector de documentos del sistema (SAF). Opción de **anonimizar** (ocultar IPs/MACs/SSID).
**FR-REP-03 (C)** — Exportar en formato compatible con Nmap XML para importar en otras herramientas.

### 4.9 Experiencia de usuario (FR-UX)

**FR-UX-01 (M) — Pantallas:**
1. **Onboarding**: qué hace la app, aviso legal (ETH-06), permisos explicados.
2. **Inicio / red actual**: tarjeta de la red, nota de seguridad del último escaneo, botón "Auditar mi red".
3. **Escaneo en curso**: fases (Wi-Fi → Descubrimiento → Puertos → Servicios → Vulnerabilidades), progreso, hosts apareciendo en vivo, cancelar.
4. **Resultados**: puntuación, hallazgos ordenados por severidad, lista de dispositivos.
5. **Detalle de dispositivo**: identidad, puertos/servicios, hallazgos, notas, "marcar como conocido".
6. **Detalle de hallazgo**: explicación, remediación, evidencia, referencias.
7. **Historial y comparación**.
8. **Ajustes**: perfil de timing, listas de puertos, comprobación SNMP (activada), API key de NVD, modo Experto, borrar datos, versión y enlace a la licencia y al código fuente. (La programación de escaneos llega en v2.)

**FR-UX-02 (M)** — Material 3 con tema claro/oscuro y colores dinámicos; accesible (TalkBack, contraste AA, tamaños de fuente escalables). La severidad nunca se comunica solo por color (icono + texto).
**FR-UX-03 (M)** — Idiomas: español e inglés desde el inicio (todas las cadenas en recursos, incluidos los textos de hallazgos).

### 4.10 Interacción con servicios (FR-INT)

En el detalle de un dispositivo, cada servicio abierto que la app sabe manejar muestra una acción para
**interactuar** con él. Es una herramienta manual: el usuario decide qué abrir y con qué credenciales.

**FR-INT-01 (M) — Detección de servicios interactivos.** Un resolvedor puro (JVM) decide qué acciones
ofrece cada puerto abierto a partir de la identificación (FR-FP-03), la pista del catálogo y la presencia
de TLS: `WEB` (HTTP/HTTPS), `FTP`, `RTSP`, `SNMP`, `MQTT`. Un puerto puede ofrecer varias acciones.
Además hay **acciones de dispositivo**, que no dependen de un puerto concreto: `UPNP_IGD` en la puerta de
enlace o en cualquier equipo que anuncie `InternetGatewayDevice`, y `ONVIF` en las cámaras (tipo
`CAMERA`, servicio mDNS `_onvif` o un puerto RTSP abierto).

**FR-INT-02 (M) — Web.** HTTP y HTTPS se abren en el **navegador del sistema** (`ACTION_VIEW`) en
`http(s)://ip:puerto/`. Se elige `https` si el servicio usa TLS. Si no hay navegador se muestra un aviso.

**FR-INT-03 (M) — Cliente FTP.** Conexión anónima por defecto o con usuario y contraseña escritos por el
usuario; modo pasivo (EPSV/PASV; la conexión de datos va siempre a la IP del servidor y se ignora la que anuncia PASV); navegar carpetas
(`MLSD`, o `LIST` si no hay `MLSD`), ver ficheros de texto pequeños (≤ 64 KB) y **descargar** ficheros
al almacenamiento que el usuario elija (SAF). Solo lectura: no hay subida, borrado ni renombrado. Avisa
de que FTP envía la contraseña sin cifrar.

**FR-INT-04 (M) — Cliente RTSP.** `OPTIONS` y `DESCRIBE` con autenticación Basic o Digest opcional,
muestra las pistas del SDP (vídeo/audio, códec) y **reproduce el vídeo** dentro de la app (Media3, por
TCP). Ofrece probar una lista corta de **rutas habituales** de cámaras (no credenciales) y abrir el
flujo en otra app. Las credenciales nunca se muestran en la URL visible.

**FR-INT-05 (M) — Cliente SNMP.** v1/v2c con comunidad escrita por el usuario (por defecto `public`).
Lee el grupo `system` y recorre (`GETNEXT`, o `GETBULK` en v2c) subárboles predefinidos (interfaces,
direcciones IP, tabla de rutas) o un OID escrito por el usuario, con un máximo de 1000 valores por
recorrido. Solo lectura: no existe `SET`.

**FR-INT-06 (M) — Límites y seguridad.**
1. Solo se conecta a direcciones auditables (ETH-01); el destino viene del escaneo.
2. Las credenciales viven solo en memoria mientras la pantalla está abierta: no se guardan ni se registran.
3. No hay pruebas automáticas de credenciales (§1.4): la única entrada de credenciales es la del usuario.
4. Todo lo recibido se trata como hostil (NFR-07): límites de tamaño, de tiempo y de número de líneas.
5. Los parsers de FTP, RTSP/SDP, SNMP, HTTP, XML y MQTT tienen tests de fuzzing (§10).
6. Las URL que anuncia el propio dispositivo (`LOCATION` de SSDP, `XAddrs` de WS-Discovery, `controlURL`,
   direcciones de servicios ONVIF y URI de vídeo) solo se usan si apuntan al **mismo host** que se audita.
   Si una URL ONVIF trae otra IP (cámaras detrás de NAT o mal configuradas) se sustituye por la del host
   auditado y se conserva el puerto y la ruta: la app nunca se conecta a un tercero.
7. El XML se procesa con un parser propio que **rechaza `DOCTYPE` y entidades** (sin XXE) y limita
   profundidad, número de elementos y tamaño (1 MB).

**FR-INT-07 (M) — UPnP IGD.** Busca el servicio del router con SSDP (`M-SEARCH` unicast al host y
multicast, aceptando solo respuestas del host), descarga su descripción y, sobre `WANIPConnection` o
`WANPPPConnection`, consulta por SOAP `GetExternalIPAddress`, `GetStatusInfo` y la tabla de
**redirecciones de puertos** (`GetGenericPortMappingEntry` por índice, máximo 256). Solo lectura: nunca
se llama a `AddPortMapping` ni a `DeletePortMapping`. La pantalla avisa de que cualquier equipo de la red
puede abrir puertos hacia Internet, marca las redirecciones permanentes (`lease = 0`) y las de puertos
delicados (administración remota, compartición de ficheros, cámaras, bases de datos). Si nadie responde,
lo indica como resultado positivo.

**FR-INT-08 (M) — MQTT.** Cliente MQTT 3.1.1 por TCP sin TLS: `CONNECT` anónimo o con usuario y
contraseña escritos por el usuario, `SUBSCRIBE` con QoS 0 a un filtro escrito por el usuario (por
defecto `#`, opcionalmente también `$SYS/#`) y escucha hasta que el usuario la detiene (máximo 10 minutos).
Muestra cada tema con su último valor, número de mensajes y si es retenido (máximo 500 temas, valores
de hasta 256 KB, mostrados como texto o hexadecimal). Avisa si el broker **acepta conexiones anónimas**.
Solo escucha: no existe `PUBLISH` desde la app (solo los acuses obligatorios del protocolo).

**FR-INT-09 (M) — ONVIF.** Localiza el servicio de la cámara con WS-Discovery (`Probe` unicast y
multicast al puerto 3702) o, si no responde, en `http://host:puerto/onvif/device_service`. Consulta
`GetSystemDateAndTime` (y calcula el desfase del reloj), `GetDeviceInformation`, `GetCapabilities`,
`GetProfiles` y `GetStreamUri`. Autenticación opcional con WS-Security `UsernameToken`
(`PasswordDigest`) y, si el servidor la pide, HTTP Digest. Avisa si la información del dispositivo se
obtiene **sin credenciales**. Cada perfil muestra su códec, resolución y **URL RTSP real**, que se abre
en el cliente RTSP (FR-INT-04). Las credenciales no viajan a la otra pantalla: hay que escribirlas allí.

**FR-INT-10 (M) — NetBIOS.** Consulta de estado de nodo (`NBSTAT`, UDP 137) al dispositivo: muestra
la **tabla completa de nombres** con su sufijo explicado (equipo, servidor de ficheros, dominio o grupo,
controlador de dominio, explorador maestro, usuario con sesión iniciada) y la MAC que informa. Avisa de
que el equipo anuncia por NetBIOS su nombre y, a veces, el usuario. Acción de dispositivo si el equipo
respondió a NetBIOS o tiene abiertos 137/UDP o 139/TCP.

**FR-INT-11 (M) — mDNS.** Consulta **unicast** al puerto 5353 del dispositivo: lista los tipos de servicio
que anuncia (`_services._dns-sd._udp.local`), sus instancias y, de cada una, puerto, nombre de host,
direcciones y **todos los registros TXT** (que suelen incluir modelo, versión de firmware, MAC o
identificadores). Si el dispositivo no responde en unicast, usa los servicios ya vistos en el escaneo.
Acción de dispositivo si el equipo se descubrió por mDNS o tiene abierto 5353/UDP.

**FR-INT-12 (M) — Google Cast.** En dispositivos con `_googlecast._tcp` o el puerto 8008, lee
`http://ip:8008/setup/eureka_info`, que estos equipos sirven **sin autenticación**: nombre, modelo,
fabricante, versión, tiempo encendido, red Wi-Fi y señal, zona horaria y si están en modo invitado.

**FR-INT-13 (M) — Shelly.** En dispositivos con `_shelly._tcp` o una web «Shelly», lee la información
del dispositivo (`/shelly`, y `Shelly.GetDeviceInfo` / `Shelly.GetStatus` en la generación 2+): modelo,
firmware, MAC y **si la autenticación está activada**. Avisa si está desactivada, porque cualquiera en la
red puede encender o apagar lo que controle. Solo lectura.

**FR-INT-14 (M) — ESPHome.** En dispositivos con `_esphomelib._tcp` o el puerto 6053, abre la API nativa
y envía `HelloRequest` y `DeviceInfoRequest` (que no exigen contraseña): nombre, modelo, versión de
ESPHome, fecha de compilación, MAC y proyecto. Si el dispositivo usa **cifrado (Noise)** lo indica como
resultado positivo; si la API va **sin cifrar** lo avisa. No envía `ConnectRequest` (no prueba contraseñas)
ni ninguna orden.

**FR-INT-15 (C) — Más clientes.** Candidatos pendientes en §12.

**FR-INT-17 (S) — Terminal Telnet y SSH.** En cada puerto Telnet (servicio `telnet`, o puertos 23 y 2323 sin identificar) o SSH (servicio `ssh`, o puertos 22 y 2222 sin identificar) el detalle del dispositivo ofrece **Terminal**. Es un terminal **de línea**, igual para los dos protocolos:
1. **Pantalla:** formulario de conexión (en SSH, usuario y contraseña; Telnet no tiene formulario porque el login lo pide el servidor en el texto), salida en monoespaciada con desplazamiento (máximo 2.000 líneas), línea de entrada con *Enviar* y teclas `Ctrl+C`, `Ctrl+D`, `Tab`, `Esc` y *repetir el último comando*.
2. **Sin emulación VT100:** se pide un terminal `dumb` y se eliminan las secuencias ANSI y los caracteres de control. Los programas a pantalla completa (`vim`, `top`) no se admiten.
3. **Telnet** (cliente propio): acepta `WILL ECHO` y `WILL SGA` del servidor y rechaza el resto de opciones. Responde `DUMB` si el servidor pide `TTYPE`. Si el servidor no hace eco, la app muestra en la salida la línea enviada.
6. **Contraseñas:** la línea de entrada tiene un botón para ocultar lo que se escribe; con la entrada oculta la app nunca repite la línea en la salida.
4. **SSH** (librería JSch, D-51): autenticación por contraseña o `keyboard-interactive`, canal `shell` con un PTY `dumb`. Antes de autenticar se muestra la **huella SHA-256 de la clave del servidor** y el usuario la acepta; no se guarda ninguna lista de hosts conocidos.
5. **Ética:** solo direcciones de la LAN auditada (ETH-01). Las credenciales solo viven en memoria. Si la autenticación falla, no hay reintento automático: el usuario decide (§1.4).

**FR-INT-16 (M) — Comprobaciones automáticas de configuración.** Tras identificar los servicios, el
escaneo ejecuta por sí solo las consultas de los clientes que **solo leen y no usan credenciales**, y guarda
el resultado en el dispositivo para que las reglas lo conviertan en hallazgos (FR-RISK-01):

| Comprobación | Dónde se ejecuta | Qué se guarda |
|---|---|---|
| UPnP IGD (FR-INT-07) | Solo en la puerta de enlace | Redirecciones de puertos (máx. 256), marcando las delicadas y las permanentes |
| Shelly (FR-INT-13) | Dispositivos Shelly | Si la autenticación está desactivada, modelo y firmware |
| ESPHome (FR-INT-14) | Dispositivos ESPHome | Si la API va cifrada y la versión de ESPHome |
| ONVIF (FR-INT-09) | Cámaras | Si `GetDeviceInformation` responde sin credenciales, y el modelo |
| NetBIOS (FR-INT-10) | Equipos que respondieron a NetBIOS | Los nombres de usuario con sesión iniciada que anuncia |
| Google Cast (FR-INT-12) | Dispositivos Cast | Nombre del dispositivo y de la red Wi-Fi que expone |
| IPP (FR-INT-18) | Impresoras con 631/TCP abierto o anunciadas por `_ipp._tcp` | Modelo, firmware, nombre y si ofrece IPPS |
| DNS del router (FR-INT-19) | Solo en la puerta de enlace | Versión del servidor DNS, si valida DNSSEC y si protege contra rebinding |
| NFS / rpcbind (FR-INT-20) | Equipos con 111/TCP o 2049/TCP abiertos | Programas RPC registrados y recursos NFS exportados con sus clientes |

Reglas: se ejecutan con concurrencia limitada y tiempos cortos según el perfil; un fallo o falta de respuesta
no genera hallazgo; nunca se prueban credenciales ni se envían órdenes; se pueden **desactivar en Ajustes**
(activadas por defecto); un escaneo reanudado no las repite si ya se completaron. En el informe anonimizado se
eliminan el nombre de la red Wi-Fi, los nombres de usuario y los nombres de dispositivo que recogen.

**FR-INT-18 (S) — IPP (impresoras).** Petición `Get-Printer-Attributes` (RFC 8011) por HTTP a 631/TCP, probando las rutas `/ipp/print`, `/ipp` y `/`, con un codificador IPP propio. Se piden `printer-make-and-model`, `printer-firmware-string-version`, `printer-name`, `printer-uri-supported` y `uri-security-supported`. El modelo y el firmware se guardan como identificación del puerto 631 si no tenía versión, para que la fase de vulnerabilidades los busque (FR-VULN-01). Si ninguna URI ofrecida usa TLS (`ipps` o seguridad `tls`), regla PRN-IPP-PLAIN. Respuesta máx. 64 KB y 64 atributos.

**FR-INT-19 (S) — DNS del router.** Consultas UDP al puerto 53 de la puerta de enlace, cada una con su id aleatorio y respuesta única:
1. **Versión:** `version.bind` de clase CHAOS, tipo TXT. Se reconocen dnsmasq, Unbound y BIND y se genera su CPE; la versión se guarda como identificación del puerto 53 (UDP o TCP) para la fase de vulnerabilidades.
2. **Control:** `example.com` A con recursión. Si no hay respuesta con dirección, el router no tiene salida a Internet y no se hacen las dos pruebas siguientes (resultado desconocido, sin hallazgo).
3. **DNSSEC:** `dnssec-failed.org` A (firma rota a propósito). `SERVFAIL` = valida; respuesta con dirección = no valida (DNS-NO-DNSSEC).
4. **Rebinding:** `10.0.0.1.nip.io` A (servicio público que devuelve la IP escrita en el nombre; si no responde, se prueba `10.0.0.1.sslip.io`). Si el router devuelve `10.0.0.1`, no filtra IPs privadas en respuestas públicas (DNS-NO-REBIND). La consulta solo contiene esa IP de ejemplo, ningún dato de la red auditada (D-52).
No se comprueba si es un resolutor abierto: eso solo se ve desde Internet.

**FR-INT-20 (S) — NFS / rpcbind.** ONC RPC v2 sobre TCP (RFC 5531, marcas de registro), credencial `AUTH_NONE`, con XDR propio:
1. `PMAPPROC_DUMP` (programa 100000, versión 2) en 111/TCP: lista de programas RPC (nombre conocido, versión, protocolo y puerto). Máx. 64 entradas.
2. Si está registrado `mountd` (100005) en TCP, `MOUNTPROC_EXPORT` (versión 3, o 1 si es la única): recursos exportados y sus clientes. Máx. 64 recursos y 16 clientes por recurso; rutas y nombres de hasta 255 bytes.
Es una consulta de lista, no un montaje: no se pide ningún identificador de fichero ni se accede a los datos. En el informe anonimizado se ocultan las rutas y los clientes.

**FR-INT-21 (S) — Terminal TCP genérico.** En cada puerto TCP abierto que no tenga otro cliente (FR-INT-01) el detalle del
dispositivo ofrece **Terminal TCP**: la misma pantalla de FR-INT-17 sin negociación ni autenticación. Muestra en texto lo que
llega (UTF-8, sin secuencias ANSI ni caracteres de control), con eco local, y envía cada línea con el fin de línea elegido
(`CRLF` por defecto, o `LF`), que se puede cambiar durante la sesión. Solo se envía lo que escribe el usuario: al conectar no se
manda nada. Solo direcciones de la LAN auditada (ETH-01).

**FR-INT-22 (S) — Wake-on-LAN.** Envía el paquete mágico (6 bytes `0xFF` y la MAC repetida 16 veces) por UDP al puerto 9, tres
veces, a la dirección de broadcast de la subred Wi-Fi actual y a `255.255.255.255`. Requiere estar conectado a una Wi-Fi.
1. **Ficha del dispositivo:** botón *Encender (Wake-on-LAN)* si se conoce la MAC (NetBIOS o ARP) y no es el teléfono ni la
   puerta de enlace.
2. **Inventario:** el caso útil, porque un equipo apagado no sale en el escaneo. Cada dispositivo tiene el botón; la MAC se
   rellena con la última vista en un escaneo y el usuario puede escribirla o corregirla, y se guarda en el inventario (D-54).
3. Se avisa de que el equipo debe tener Wake-on-LAN activado (BIOS/UEFI y tarjeta de red) y que por Wi-Fi casi nunca funciona.
   La app no puede saber si el equipo se ha encendido: después hay que escanear.

**FR-INT-23 (S) — Cliente SMB (solo manual).** En el puerto 445/TCP (servicio `smb` o `microsoft-ds`) el detalle del
dispositivo ofrece **Carpetas compartidas**. Nunca se ejecuta durante el escaneo: listar recursos de forma anónima ya es un
intento de inicio de sesión (§1.4).
1. **Inicio de sesión:** usuario, contraseña y dominio opcional, o *Entrar como invitado* elegido de forma explícita. Las
   credenciales solo viven en memoria mientras la pantalla está abierta (FR-INT-06). Si la autenticación falla no se
   reintenta: se muestra el motivo (usuario o contraseña, cuenta desactivada, acceso denegado).
2. **Servidor:** dialecto negociado (SMB 2.0.2 a 3.1.1), si exige firma y si cifra. SMB1 no se admite: si el servidor solo
   habla SMB1 se indica (la identificación de servicios ya genera SVC-SMBv1).
3. **Recursos:** lista de recursos con `NetrShareEnum` nivel 1 (DCE/RPC sobre la tubería `srvsvc`, con codificador NDR propio,
   máx. 256 recursos): nombre, tipo (disco, impresora, IPC) y comentario. Los recursos ocultos (`$`) se marcan. Solo se pueden
   abrir los de disco.
4. **Navegación de solo lectura:** carpetas y ficheros con tamaño y fecha (máx. 2.000 entradas por carpeta), vista previa de
   texto (máx. 64 KB) y descarga al almacenamiento del teléfono con el selector del sistema (SAF), como en FTP (FR-INT-03). No
   hay escritura, borrado ni cambio de nombre.
5. **Ética:** solo direcciones de la LAN auditada (ETH-01), DFS desactivado (una referencia DFS podría llevar a otro equipo) y
   solo autenticación NTLM.

**FR-INT-24 (S) — Ejecución remota de administración (estilo PsExec, solo manual).** Desde una sesión SMB ya iniciada con
credenciales de **administrador** sobre un host **Windows**, el detalle ofrece **Administración remota**: ejecutar comandos en el
equipo de forma autenticada, como lo haría `PsExec` o `sc.exe \\host`. No es un exploit: exige credenciales válidas de admin y usa
los canales de administración publicados por Windows (`IPC$` → tubería `\PIPE\svcctl` → Service Control Manager, MS-SCMR). Nunca se
ejecuta durante el escaneo ni de forma automática.
1. **Mecanismo (modelo *smbexec*, sin binario soltado, D-57):** por cada comando se crea un servicio temporal cuyo `binPath` es
   `%COMSPEC% /Q /c <comando> > C:\Windows\Temp\<aleatorio>.txt 2>&1`, se arranca (corre como SYSTEM), se espera a que termine, se
   lee la salida de `C$` y se **borra la salida y el servicio**. No se sube ningún ejecutable al destino.
2. **Solo Windows + solo admin:** si el enlace a `svcctl` falla, el servidor no admite ejecución remota (p. ej. Samba/NAS) y se
   indica. Si `ROpenSCManagerW`/`RCreateServiceW` devuelve `ACCESS_DENIED`, las credenciales no son de administrador y se indica.
3. **Consentimiento por comando:** antes de ejecutar, un diálogo muestra el comando exacto y el nombre del servicio que se creará.
   Cada ejecución es una acción que el usuario confirma de forma explícita (categoría «permiso explícito requerido»).
4. **Transparencia, sin evasión:** el servicio lleva un nombre visible y fijo (`WGnetAuditExec_xxxx`), sin ofuscación, sin
   persistencia y sin ningún intento de eludir antivirus/EDR. La pantalla **avisa** de que la creación remota de servicios es un
   indicador que el propio EDR del usuario puede registrar o bloquear (evento 7045), y de que el comando corre como SYSTEM.
5. **Limpieza garantizada:** parar + borrar el servicio y borrar el fichero de salida se hacen **siempre**, incluso ante error o
   cancelación. Un comando de larga duración se corta por *timeout* y se devuelve la salida parcial.
6. **Registro de auditoría:** la pantalla lleva un historial en memoria de los comandos ejecutados y su resultado.
7. **Ética:** solo LAN auditada (ETH-01), credenciales solo en memoria (FR-INT-06), solo NTLM, sin reintentos (§1.4) y **sin
   automatizar comandos a partir de hallazgos** — el usuario teclea cada comando a mano.

---

## 5. Requisitos no funcionales

| ID | Categoría | Requisito |
|---|---|---|
| NFR-01 | Rendimiento | Auditoría rápida (descubrimiento + top 100 puertos + fingerprint) de una /24 con ~20 hosts en **≤ 90 s** en un dispositivo de gama media, perfil Normal. |
| NFR-02 | Rendimiento | La UI mantiene 60 fps durante el escaneo; ningún I/O en el hilo principal (StrictMode activo en debug). |
| NFR-03 | Recursos | Uso de memoria del escaneo < 150 MB para una /22 con top 1000 puertos. Descriptores de fichero abiertos acotados por la concurrencia configurada (nunca > 512). |
| NFR-04 | Batería | Sin wakelocks fuera de un escaneo activo. El escaneo periódico solo con red no medida. |
| NFR-05 | Fiabilidad | Escaneo reanudable por fases tras muerte del proceso (PLT-10). Fallos de un host/puerto no abortan el escaneo. |
| NFR-06 | Seguridad | Base de datos local cifrada (SQLCipher o equivalente con clave en Android Keystore). `allowBackup=false` o reglas de backup que excluyan los datos de escaneo. Solo HTTPS hacia APIs externas, con `network_security_config` que prohíbe cleartext excepto hacia la LAN para las sondas. |
| NFR-07 | Seguridad | Todo el parseo de respuestas de red (banners, XML UPnP, HTTP, TLS) se trata como entrada hostil: límites de tamaño, timeouts de lectura, XML con DTD/entidades externas desactivadas (anti-XXE), sin evaluación de contenido. |
| NFR-08 | Privacidad | Cumple ETH-04/05. Ninguna dependencia con SDK de analítica o publicidad. |
| NFR-09 | Compatibilidad | minSdk 29 (Android 10), targetSdk 36, compileSdk 37 (lo exigen las librerías AndroidX actuales; no cambia el comportamiento en ejecución). Probado en al menos Pixel, Samsung y Xiaomi. |
| NFR-10 | Calidad | Cobertura de tests ≥ 80 % en módulos de dominio y parsers. |
| NFR-11 | Mantenibilidad | Bases de firmas, puertos y reglas en ficheros de datos versionados, actualizables sin cambiar código. |
| NFR-12 | Tamaño | APK release < 25 MB (incluyendo base de firmas y tabla OUI comprimida). |
| NFR-13 | Distribución | APK release firmado con clave propia (APK Signature Scheme v2+), publicado con su hash SHA-256 y notas de versión. Builds reproducibles como objetivo (S). Sin actualizador automático en v1: la pantalla "Acerca de" muestra la versión y enlaza a la página de releases. |
| NFR-14 | Licencias | Todas las dependencias y ficheros de datos deben tener licencia compatible con la del proyecto (D-03). Pantalla de licencias de terceros generada en build. |

---

## 6. Diseño técnico

### 6.1 Stack

| Capa | Elección |
|---|---|
| Lenguaje | Kotlin (100 %), corrutinas y `Flow` |
| UI | Jetpack Compose + Material 3, Navigation Compose |
| Arquitectura | Clean Architecture modular + MVVM/UDF (ViewModel → `StateFlow<UiState>`) |
| DI | Hilt |
| Persistencia | Room (+ cifrado), DataStore para preferencias |
| Red externa | OkHttp + Retrofit o Ktor client, kotlinx.serialization |
| Sockets LAN | `java.nio` / `java.net.Socket` y `android.system.Os` para ICMP |
| Tareas | Foreground Service (escaneo largo); WorkManager solo en v2 para el escaneo periódico |
| PDF | `android.graphics.pdf.PdfDocument` (sin dependencias) |
| Build | Gradle Kotlin DSL, version catalog, convention plugins |
| Calidad | Android Lint (también en módulos JVM), JUnit 5 en módulos Kotlin puros, JUnit 4 en módulos Android, MockK, Turbine, Robolectric, Compose UI tests. ktlint/detekt pendientes (detekt 1.x no soporta Kotlin 2.3) |

### 6.2 Implementación del ICMP ping (PLT-02)

```
IcmpPinger (interfaz)
 ├─ DatagramIcmpPinger   ← principal: Os.socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
 │                          Os.sendto(echo request) / Os.poll + Os.recvfrom
 │                          el kernel asigna el identificador; correlación por seq
 ├─ ExecPingPinger       ← fallback: /system/bin/ping -c 1 -W <s> <ip> (proceso por host, concurrencia baja)
 └─ ReachablePinger      ← último recurso: InetAddress.isReachable() (puede usar TCP 7)
```
- Al arrancar se ejecuta una **autocomprobación** contra el gateway para elegir la implementación disponible.
- `DatagramIcmpPinger` usa **un único socket** para todo el barrido, enviando a ritmo controlado y recibiendo en una corrutina dedicada (patrón *sender/receiver* como masscan, a pequeña escala).

### 6.3 Módulos Gradle

```
:app                         Activity, navegación, DI raíz, FGS
:core:model                  Entidades de dominio puras (sin Android)
:core:common                 Resultados, dispatchers, utilidades IP/CIDR
:core:data                   Room, DAOs, repositorios, cifrado
:core:ui                     Tema, componentes Compose compartidos
:net:platform                Info de red/Wi-Fi, permisos, MulticastLock, binding de red
:scan:engine                 Orquestador, scheduler de concurrencia, perfiles de timing, checkpoints
:scan:discovery              ICMP, TCP ping, mDNS, SSDP/UPnP, NetBIOS, PTR, LLMNR
:scan:ports                  TCP connect, sondas UDP
:scan:fingerprint            Motor de sondas, matcher de firmas, TLS, inferencia de dispositivo
:intel:vulndb                Clientes NVD/KEV/EPSS, rate limiter, caché, resolución CPE
:intel:rules                 Motor de reglas → Findings, puntuación
:interact:clients            Resolvedor de servicios interactivos y clientes FTP, RTSP y SNMP (JVM)
:feature:home | :feature:scan | :feature:results | :feature:device | :feature:history | :feature:settings | :feature:interact
:report                      Generación PDF/JSON
:testing                     Fakes, servidor de sondas falso, fixtures
```
Regla de dependencias: `feature:*` → dominio (`core:model`, casos de uso); los módulos `scan:*` e `intel:*` no dependen de Android salvo `net:platform`, para poder testearlos en JVM.

### 6.4 Arquitectura del motor de escaneo

```
            ┌──────────────────────── ScanOrchestrator ────────────────────────┐
 ScanRequest│                                                                   │ Flow<ScanEvent>
 ──────────►│ Fase 0 WifiAudit ─► Fase 1 Discovery ─► Fase 2 Ports ─► Fase 3 FP ├──────────────► UI / Repo
            │                       (ICMP ∥ TCPping ∥ mDNS ∥ SSDP ∥ NBNS)       │
            │                                         └──► Fase 4 VulnLookup ─► Fase 5 Rules/Score
            └────────────┬───────────────────────────────────────┬──────────┘
                         │ ConcurrencyLimiter (Semaphore global +│ por host)
                         │ AdaptiveTimeout (srtt/rttvar por host)│
                         │ CheckpointStore (persistencia por fase)
```
- Las fases 2–3 se ejecutan en **pipeline**: en cuanto un host se descubre se encola para escaneo de puertos, y cada puerto abierto se encola para fingerprinting. Así el usuario ve resultados desde los primeros segundos.
- La fase 4 se agrupa por CPE único (deduplicación: 10 dispositivos con el mismo firmware = 1 consulta).
- `ScanEvent` (sealed): `PhaseStarted`, `HostFound`, `HostUpdated`, `PortResult`, `ServiceIdentified`, `VulnerabilitiesResolved`, `FindingRaised`, `Progress`, `PhaseCompleted`, `Warning`, `Completed`, `Cancelled`, `Failed`.

### 6.5 Interfaces principales (contrato)

```kotlin
interface HostDiscoverer {
    val method: DiscoveryMethod
    fun discover(target: TargetRange, profile: TimingProfile): Flow<DiscoveryHit>
}

interface PortScanner {
    fun scan(host: InetAddress, ports: PortSet, profile: TimingProfile): Flow<PortResult>
}

interface ServiceFingerprinter {
    suspend fun identify(host: InetAddress, port: Int, proto: Protocol, hint: ServiceHint?): ServiceFingerprint
}

interface VulnerabilityRepository {
    suspend fun lookup(cpe: Cpe, version: String?): VulnLookupResult   // usa caché, respeta rate limit
}

interface FindingRule {
    val id: String
    fun evaluate(ctx: RuleContext): List<Finding>
}
```

---

## 7. Modelo de datos

### 7.1 Entidades (Room)

```
Network        (id, ssid, bssidGateway, cidr, gatewayIp, firstSeen, lastSeen, authorizedAt, label)
ScanSession    (id, networkId, startedAt, finishedAt, profile, portSet, status, score, grade, appVersion, sigDbVersion)
WifiSnapshot   (id, sessionId, securityType, wps, band, standard, rssi, neighborsJson)
Host           (id, networkId, fingerprintKey, displayName, userLabel, trusted, firstSeen, lastSeen, deviceType, vendor, model, os)
HostObservation(id, sessionId, hostId, ip, mac?, macSource?, rttMs, methods[], hostnames[])
PortObservation(id, sessionId, hostId, port, proto, state, reason, latencyMs)
Service        (id, portObservationId, service, product, version, extraInfo, confidence, evidence, tlsInfoJson)
ServiceCpe     (serviceId, cpe23, source)
CveCache       (cveId, json, cvssV31, cvssV40, severity, published, modified, fetchedAt)
CpeCveIndex    (cpe23, cveId, versionMatch, fetchedAt)
KevEntry       (cveId, dateAdded, dueDate, knownRansomware)
EpssScore      (cveId, epss, percentile, date)
Finding        (id, sessionId, hostId?, portObservationId?, ruleId, severity, confidence, status[OPEN|ACCEPTED|RESOLVED], acceptedReason, refsJson)
```

### 7.2 Enumeraciones clave
`DiscoveryMethod {ICMP, TCP_PING, MDNS, SSDP, NETBIOS, PTR, LLMNR, ARP_OPPORTUNISTIC, SELF, GATEWAY}` ·
`PortState {OPEN, CLOSED, FILTERED, OPEN_FILTERED, UNREACHABLE}` ·
`Severity {CRITICAL, HIGH, MEDIUM, LOW, INFO}` ·
`Confidence {HIGH, MEDIUM, LOW}`

### 7.3 Identidad de host entre escaneos (PLT-03/04)
Como la IP cambia (DHCP) y la MAC no está disponible o es aleatoria, `fingerprintKey` es un hash de los identificadores más estables disponibles, por orden de preferencia: UUID UPnP (`UDN`) → nombre de instancia mDNS / hostname → nombre NetBIOS → huella de certificado TLS → huella de host SSH → (IP + conjunto de puertos abiertos) como último recurso con baja confianza. La reconciliación admite coincidencia parcial y el usuario puede fusionar/separar hosts manualmente.

### 7.4 Base de firmas de servicios
Fichero de datos versionado (`assets/signatures/services.v{N}.json`), formato propio:

```json
{
  "version": 1,
  "probes": [
    {
      "id": "http-get",
      "proto": "tcp",
      "ports": [80, 8080, 8000, 8008, 8443, 443],
      "tls": "auto",
      "payload": "GET / HTTP/1.0\\r\\nHost: {host}\\r\\nUser-Agent: WGnetAudit\\r\\n\\r\\n",
      "intrusiveness": "none",
      "readTimeoutMs": 2000,
      "matches": [
        {
          "service": "http",
          "pattern": "(?s)^HTTP/1\\.[01] \\d{3}.*?\\r\\nServer: lighttpd/([\\d.]+)",
          "product": "lighttpd",
          "version": "$1",
          "cpe": "cpe:2.3:a:lighttpd:lighttpd:$1:*:*:*:*:*:*:*"
        }
      ]
    }
  ]
}
```
El matcher compila las expresiones una vez, con límite de tiempo por evaluación (protección contra ReDoS sobre banners hostiles).

### 7.5 Lista de puertos y OUI
- `assets/ports/top-home.v{N}.json`: lista curada propia (rápida/estándar) con nombre de servicio y "por qué importa".
- `assets/oui/oui.v{N}.bin`: tabla OUI del registro público del IEEE, compactada (prefijo → fabricante), usada solo si hay MAC disponible.

### 7.6 Esquema de exportación JSON
`wgnetaudit-report.schema.json` (JSON Schema draft 2020-12), con `schemaVersion` semántico. Contenido: metadatos del escaneo, red (opcionalmente anonimizada), hosts, puertos, servicios, CVEs, findings y puntuación.

---

## 8. Permisos

| Permiso | Uso | Obligatorio |
|---|---|---|
| `INTERNET` | Sockets LAN (incluido SNMP UDP 161) y APIs de vulnerabilidades | Sí |
| `ACCESS_NETWORK_STATE` | Detectar red activa | Sí |
| `ACCESS_WIFI_STATE` | Info de la Wi-Fi | Sí |
| `CHANGE_WIFI_MULTICAST_STATE` | MulticastLock para mDNS/SSDP | Sí |
| `ACCESS_FINE_LOCATION` | SSID/BSSID (y escaneo Wi-Fi en API < 33) | No: sin él no hay auditoría Wi-Fi |
| `NEARBY_WIFI_DEVICES` (`neverForLocation`) | Escaneo de redes Wi-Fi en API 33+ | No |
| `CHANGE_WIFI_STATE` | Solicitar escaneo Wi-Fi (FR-WIFI-07) | Sí |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC` | Escaneos largos | Sí |
| `POST_NOTIFICATIONS` | Progreso y alertas | No |

Los permisos de ubicación se piden en contexto (al tocar "Auditar Wi-Fi"), no en el arranque.

---

## 9. Comportamiento del escaneo: detalles

### 9.1 Objetivo por defecto
Subred de la interfaz Wi-Fi (`LinkAddress`). Excluir dirección de red y broadcast. IPv6: en v1 solo descubrimiento pasivo (mDNS, vecinos que respondan a multicast `ff02::1` vía ping socket ICMPv6) y escaneo de los hosts IPv6 encontrados; no se barren rangos /64.

### 9.2 Orden de prioridad
1. Gateway. 2. Hosts con servicios anunciados por mDNS/SSDP. 3. Resto en orden de descubrimiento. Dentro de un host, puertos en orden de probabilidad (lista curada), no numérico.

### 9.3 Ser buen ciudadano en la red
- Tope global de paquetes/segundo por perfil (Sigiloso 50 pps, Normal 500, Agresivo 2000).
- Reducción automática de concurrencia si aumentan timeouts/errores `ENOBUFS`/`EMFILE` (control de congestión AIMD).
- Todos los sockets se cierran en `finally`; `SO_LINGER 0` en connect scan para no dejar conexiones en TIME_WAIT masivas.

### 9.4 Checkpoints
Al completar cada host en cada fase se persiste su estado. Al reanudar, el orquestador salta lo completado. Un escaneo interrumpido más de 24 h se marca como `ABANDONED`.

---

## 10. Estrategia de pruebas

| Nivel | Qué | Herramientas |
|---|---|---|
| Unitarias (JVM) | CIDR/IP, perfiles de timing, timeout adaptativo, parsers (mDNS, SSDP, NBNS, TLS, HTTP), matcher de firmas, motor de reglas, puntuación, rate limiter | JUnit5, MockK, Turbine, kotlinx-coroutines-test |
| Contrato | Clientes NVD/KEV/EPSS contra respuestas grabadas | MockWebServer + fixtures JSON |
| Integración JVM | Motor completo contra un **laboratorio falso** en loopback (servidores TCP que imitan banners/respuestas) | `:testing` |
| Laboratorio real | Red de pruebas con contenedores Docker (OpenSSH antiguo, vsftpd, lighttpd, Redis sin auth, Mosquitto, Samba con SMB1, servidor UPnP) + router real | Script `lab/docker-compose.yml`, checklist manual |
| Instrumentadas | Permisos, FGS, ICMP datagram socket en dispositivo real/emulador | AndroidX Test, Compose UI Test |
| Fuzzing | Parsers con entradas aleatorias/truncadas | Jazzer o generadores propios |
| Regresión de firmas | Cada firma tiene al menos un banner de ejemplo que debe coincidir | Test parametrizado sobre `services.v{N}.json` |

Criterio de "hecho" para cada requisito M: CA automatizados en verde + verificado en el laboratorio real.

---

## 11. Riesgos y decisiones

| ID | Riesgo | Mitigación |
|---|---|---|
| **R-01** | **Licencia de datos de Nmap** (`nmap-service-probes`, `nmap-services`, `nmap-os-db`): la Nmap Public Source License añade condiciones a la GPLv2 que no encajan con Apache-2.0 ni con GPL-3.0 sin revisión legal. | **Base de firmas propia** (§7.4) bajo la licencia del proyecto. No copiar ficheros de Nmap a ningún repositorio ni asset. |
| R-02 | Sin tienda, los usuarios no reciben actualizaciones (firmas, correcciones de seguridad) de forma automática. | NFR-13: releases firmados con hash publicado y aviso de versión en "Acerca de". Valorar en v2 la descarga firmada de la base de firmas separada de la app. |
| R-03 | Falsos positivos de CVEs por backports y CPEs ambiguos. | Niveles de confianza (FR-VULN-05), lenguaje prudente, posibilidad de corregir CPE. |
| R-04 | Fragmentación OEM (ping sockets deshabilitados, procesos matados). | Autocomprobación con fallbacks (§6.2), checkpoints, matriz de dispositivos de prueba. |
| R-05 | Límite de tasa de NVD hace lenta la fase 4 sin API key. | Deduplicación por CPE, caché, cola priorizada, API key opcional del usuario. Valorar un **snapshot offline** de CVEs para los ~500 productos domésticos más comunes (C). |
| R-06 | Redes grandes (/16) en modo Experto. | Aviso, estimación de duración previa y límite duro configurable. |
| R-07 | Un escaneo agresivo puede afectar dispositivos IoT frágiles. | Perfil Normal por defecto conservador, Sigiloso recomendado para IoT, nada de sondas intrusivas (FR-FP-05). |
| R-08 | La consulta SNMP `public` activada por defecto puede hacer saltar alertas en redes con IDS. | Es un único `GetRequest` de solo lectura por host; se explica en el detalle del hallazgo y se puede desactivar en Ajustes (FR-PORT-06). |

### 11.1 Registro de decisiones

| ID | Fecha | Decisión | Afecta a |
|---|---|---|---|
| D-01 | 2026-11-15 | Nombre **WGnetAudit**; applicationId `com.wgnetaudit.app`. | Cabecera, M0 |
| D-02 | 2026-11-15 | Distribución **solo como APK propio**. Sin Google Play ni F-Droid en v1. | R-02, NFR-13 |
| D-03 | 2026-11-15 | Licencia **GPL-3.0-or-later**: impide forks cerrados de una herramienta de seguridad y admite dependencias Apache-2.0, MIT y BSD. No se admiten dependencias GPL-2.0-only ni propietarias. Cada fichero fuente lleva cabecera `SPDX-License-Identifier: GPL-3.0-or-later`. | R-01, NFR-14 |
| D-04 | 2026-11-15 | El **escaneo periódico con alertas** (FR-DISC-07) pasa a **v2**. | FR-DISC-07, §6.1 |
| D-05 | 2026-11-15 | La comprobación **SNMP `public` se activa por defecto** (desactivable). | FR-PORT-06, R-08 |
| D-06 | 2026-11-15 | **minSdk 29** (Android 10), targetSdk 36. | NFR-09 |
| D-07 | 2026-11-15 | Toolchain de M0: AGP 9.4.1, Gradle 9.8.2, Kotlin 2.3.21, compileSdk 37. | §6.1, NFR-09 |
| D-08 | 2026-11-15 | M1: en subredes mayores que /22 el descubrimiento se limita por defecto a la /24 del dispositivo y se avisa al usuario; el rango manual llega con el modo Experto. | FR-NET-02, §9.1 |
| D-09 | 2026-11-15 | M1: la resolución PTR solo se consulta a servidores DNS con dirección privada; con un DNS público se omite para no revelar IPs internas a terceros. | FR-DISC-03, ETH-04 |
| D-10 | 2026-11-15 | M1: mDNS y SSDP usan consultas desde puerto efímero (respuesta unicast, RFC 6762 §6.7); la descripción UPnP solo se descarga si la URL apunta por `http` al mismo equipo que respondió. | FR-DISC-03, NFR-07 |
| D-11 | 2026-11-15 | M1: el ping ICMP por ping socket correlaciona respuestas con la IP e instante de envío incluidos en el payload, sin leer la dirección de origen. | §6.2 |
| D-12 | 2026-11-15 | M1: los resultados del descubrimiento se mantienen en memoria durante la sesión; su persistencia (historial, inventario y FR-DISC-06) se hace en M5. | FR-DISC-06, FR-REP-01 |
| D-13 | 2026-11-15 | M2: los checkpoints reanudables (§9.4) se implementan en M5 junto con la persistencia de resultados (D-12); en M2 el proceso se protege con el servicio en primer plano (PLT-09). | §9.4, PLT-10 |
| D-14 | 2026-11-15 | M2: lista curada propia de ~100 puertos TCP domésticos (`top-home.v1.txt`); "Estándar" = curada + 1–1024; "Completo" = 1–65535 (sin exponer hasta el modo Experto). | FR-PORT-02, R-01 |
| D-15 | 2026-11-15 | M2: tiempo de espera TCP adaptativo con suelo de 300 ms y semilla del RTT del descubrimiento; ritmo con control AIMD ante errores locales; un host se abandona tras 3 `EHOSTUNREACH` sin ninguna respuesta. | FR-PORT-04, §9.3 |
| D-16 | 2026-11-15 | M2: las opciones de escaneo (puertos y velocidad) se eligen en la pantalla de inicio hasta que exista Ajustes. | FR-UX-01 |
| D-17 | 2026-11-15 | M3: para leer banners HTTPS de dispositivos con certificado autofirmado se usa TLS sin validar el certificado (`InsecureTls`), aislado en `:scan:fingerprint` y documentado en `lint.xml`. Por esas conexiones nunca se envían credenciales ni datos del usuario; el certificado se analiza aparte con ClientHello propios. | FR-FP-01, FR-FP-02, NFR-06 |
| D-18 | 2026-11-15 | M3: base de firmas propia v1 con 134 firmas en 11 sondas, generada por `tools/gen_signatures.py` (cada firma con ejemplo verificado en tests), más un analizador HTTP genérico (`Server`, título, realm) para lo que no casa. El hash del favicon queda para una versión posterior. | §7.4, FR-FP-01 |
| D-19 | 2026-11-15 | M3: no se envía nada a los puertos 9100 y 515 (podría imprimir una página), 5555 (ADB muestra un aviso en el otro dispositivo) ni 62078. Se identifican solo por el número de puerto. | FR-FP-05 |
| D-20 | 2026-11-15 | M3: la identificación cubre los puertos TCP; en UDP se aprovecha lo que ya devuelven las sondas de M2 (p. ej. `sysDescr` de SNMP para el sistema operativo). | FR-FP-01, FR-FP-04 |
| D-21 | 2026-11-15 | M4: la caché de vulnerabilidades es una tabla clave-valor (`key_value`) en la BD cifrada con datos ya reducidos (solo los campos usados), en lugar de las tablas normalizadas `CveCache`/`CpeCveIndex`/`KevEntry`/`EpssScore` de §7.1. Migración 1→2 probada. | §7.1, FR-VULN-03 |
| D-22 | 2026-11-15 | M4: se consulta NVD por producto (`virtualMatchString` sin versión) y el rango de versiones afectado se evalúa en local. Así una sola consulta sirve para cualquier versión y la caché funciona sin conexión. | FR-VULN-01, FR-VULN-05 |
| D-23 | 2026-11-15 | M4: los CVE de un producto cuya versión no se conoce no se listan como afectaciones; solo se informa del número total (FR-VULN-01). Un CPE resuelto por nombre o un servicio de distribución con backports rebajan "confirmada" a "probable". | FR-VULN-02, FR-VULN-05 |
| D-24 | 2026-11-15 | M4: la clave personal de NVD se introduce en la tarjeta de opciones de Inicio (hasta que exista Ajustes) y se guarda en la BD cifrada; nunca se vuelve a mostrar. | FR-VULN-04, D-16 |
| D-25 | 2026-11-15 | M5 se divide en M5a (auditoría Wi-Fi, motor de reglas, hallazgos, nota y riesgos aceptados) y M5b (persistencia de resultados, historial y comparación, inventario con dispositivos nuevos, checkpoints, informes PDF/JSON). La regla INV-NEW-DEVICE pasa a M5b porque necesita el inventario. | §12, FR-DISC-06 |
| D-26 | 2026-11-15 | M5a: nota A–F con umbrales A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 55, E ≥ 40, F < 40; un hallazgo crítico abierto limita a D. | FR-RISK-03 |
| D-27 | 2026-11-15 | M5a: las vulnerabilidades se agrupan en un hallazgo por servicio (gravedad = la peor CVE) más uno aparte si hay CVE en CISA KEV, en lugar de un hallazgo por CVE. Se añade la regla `svc_adb` (ADB por red, alta). | FR-RISK-01 |
| D-28 | 2026-11-15 | M5a: la seguridad Wi-Fi, WPS y las redes gemelas salen de los resultados en caché del escaneo Wi-Fi del sistema (sin forzar escaneos, PLT-07). En Android 13+ se pide `NEARBY_WIFI_DEVICES` con `neverForLocation`. | FR-WIFI-01..03, PLT-05 |
| D-29 | 2026-11-15 | M5a: los riesgos aceptados se guardan en la BD cifrada con la clave regla+IP+puerto; en M5b pasarán a usar la identidad estable del host (§7.3). | FR-RISK-04 |
| D-30 | 2026-11-15 | M5b: cada escaneo se guarda como una fila `scan_session` (resumen para listar) con la instantánea completa en JSON dentro de la BD cifrada, en lugar de las tablas normalizadas `Host`/`HostObservation`/`PortObservation`/`Service`/`Finding` de §7.1. El modelo de dominio es `@Serializable`. Migración 2→3 automática de Room, con test instrumentado. | §7.1, FR-REP-01 |
| D-31 | 2026-11-15 | M5b: los puntos de reanudación se guardan al cerrar cada fase (no por host); al reanudar se parte de los hosts conocidos y se saltan las fases completadas. Si la interrupción ocurrió durante el descubrimiento, este se repite. | §9.4, D-13 |
| D-32 | 2026-11-15 | M5b: el primer escaneo completado de una red forma la línea base del inventario y no genera avisos de dispositivo nuevo. La regla `inv_new_device` es informativa, o media si el dispositivo nuevo además tiene hallazgos altos o críticos. | FR-DISC-06 |
| D-33 | 2026-11-15 | M5b: las claves de los hallazgos (y de los riesgos aceptados) usan la identidad estable del host (§7.3) en lugar de la IP. Los riesgos aceptados antes de M5b con la clave por IP dejan de aplicarse. | FR-RISK-04, D-29 |
| D-34 | 2026-11-15 | M5b: la anonimización sustituye las IPs por direcciones de 198.18.0.0/15 (RFC 2544) y elimina MAC, SSID/BSSID, nombres, evidencias y datos de certificados. El esquema del JSON está en `docs/wgnetaudit-report.schema.json`. | FR-REP-02, §7.6 |
| D-35 | 2026-11-16 | M6: pantalla de Ajustes persistente (`:feature:settings`): puertos, velocidad, **interruptor SNMP `public`** (cumple FR-PORT-06 «desactivable en Ajustes»), clave NVD y «Borrar todos los datos». Sustituye a D-16 y D-24. | FR-UX-01, FR-PORT-06 |
| D-36 | 2026-11-16 | M6: el escáner TCP limita los hosts activos a la vez y recorre la lista de puertos por índice compartido; prueba de carga: /22 × 1000 puertos (≈1 M sondas) sin superar la concurrencia del perfil. | NFR-03 |
| D-37 | 2026-11-16 | M6: el fuzzing se hace con tests JVM de semilla fija (DNS, NetBIOS, SSDP/UPnP, HTTP, TLS, SMB/RFB, SNMP, NVD/KEV/EPSS, matcher de firmas) en lugar de Jazzer. Encontró un fallo real: un CVE con campos de tipo inesperado tumbaba la consulta de todo el producto; ahora se descarta solo ese CVE. | §10, NFR-07 |
| D-38 | 2026-11-16 | M6: accesibilidad comprobada automáticamente con Robolectric (todo elemento pulsable tiene texto o descripción; interruptores y casillas pulsables en toda la fila; la nota se lee como frase). La prueba manual con TalkBack y tamaños de letra grandes queda pendiente. | FR-UX-02 |
| D-39 | 2026-11-16 | M6: ktlint/detekt no se adoptan en v1; el control de calidad es Android Lint con `abortOnError` (también en módulos JVM), los avisos del compilador y la comprobación de cabeceras y licencias. | §6.1 |
| D-40 | 2026-11-16 | M6: probado en un Xiaomi con Android 16. Faltan Pixel y Samsung de la matriz de NFR-09. | NFR-09 |
| D-41 | 2026-11-16 | M7: los clientes interactivos van en `:interact:clients` (JVM, sin dependencias externas, con su propio códec BER SNMP completo) y las pantallas en `:feature:interact`. El códec mínimo del escaneo (`SnmpCodec`) se mantiene. | §6.3, FR-INT |
| D-42 | 2026-11-16 | M7: el vídeo RTSP se reproduce con **Media3** (Apache-2.0, permitido por la comprobación de licencias); el resto de protocolos se implementan a mano. | FR-INT-04 |
| D-43 | 2026-11-16 | M7: la web se abre en el navegador del sistema y no en un WebView propio: el navegador gestiona los certificados autofirmados con su propio aviso y no hay que mantener un motor web. | FR-INT-02 |
| D-44 | 2026-11-16 | M8: HTTP/SOAP, XML y MQTT se implementan a mano en `:interact:clients` (sin librerías). El XML usa un parser propio porque el `DocumentBuilderFactory` de Android no permite desactivar `DOCTYPE` de forma fiable. | FR-INT-06, FR-INT-07..09 |
| D-45 | 2026-11-16 | M8: UPnP IGD y ONVIF son acciones de dispositivo y no de puerto: el servicio se localiza por descubrimiento (SSDP, WS-Discovery) y no siempre corresponde a un puerto escaneado. | FR-INT-01 |
| D-46 | 2026-11-16 | M8: MQTT sobre TLS (8883) queda fuera: exigiría aceptar cualquier certificado. | FR-INT-08 |
| D-47 | 2026-11-17 | M9: `:interact:clients` reutiliza el códec DNS y la petición NBSTAT de `:scan:discovery` (mismo proyecto y licencia) en lugar de duplicarlos. | FR-INT-10, FR-INT-11 |
| D-49 | 2026-11-17 | M10: las comprobaciones automáticas (FR-INT-16) son una fase nueva del motor, `CHECKS`, entre la identificación de servicios y la búsqueda de vulnerabilidades. El motor usa los clientes de `:interact:clients` y guarda los resultados en `Host.checks`; las reglas siguen sin hacer tráfico de red. | FR-INT-16, FR-RISK-01 |
| D-50 | 2026-11-17 | M12: para conectar se usa `ACTION_WIFI_ADD_NETWORKS` y el panel Wi-Fi del sistema, no `WifiNetworkSpecifier`. `WifiNetworkSpecifier` crea una conexión local, sin Internet y ligada a la app: no es lo que el usuario espera al pulsar "Conectar". | FR-WIFI-07 |
| D-52 | 2026-11-18 | M14: la prueba de rebinding usa nip.io (con sslip.io de respaldo): es la forma de obtener un nombre público que resuelva a una IP privada sin montar un dominio propio. La consulta lleva una IP de ejemplo fija (10.0.0.1) y pasa por el DNS del router, como cualquier otra resolución. | FR-INT-19 |
| D-56 | 2026-11-18 | M16: SMB con smbj 0.15.0 (Apache-2.0) y su proveedor criptográfico de BouncyCastle (licencia tipo MIT), que trae MD4/AES-CMAC que Android no garantiza. La lista de recursos se hace con un DCE/RPC mínimo propio en vez de la librería dcerpc de Rapid7, que arrastra Guava, commons-io y commons-lang3. Solo NTLM: el autenticador SPNEGO/Kerberos de smbj usa `org.ietf.jgss`, que Android no tiene. Coste: unos 1–2 MB más tras R8. | FR-INT-23 |
| D-54 | 2026-11-18 | M15: la MAC de cada dispositivo se guarda en el inventario (columna `last_mac`, migración automática de Room 3→4): Wake-on-LAN sirve sobre todo para equipos apagados, que no salen en el escaneo actual. Solo se guarda la MAC que ya se conocía (NetBIOS, ARP) o la que escribe el usuario. | FR-INT-22 |
| D-55 | 2026-11-18 | M15: el mapa de canales usa un modelo sencillo de ocupación (peso por señal y solape en 2,4 GHz) porque Android no da el ancho de canal de los vecinos en todas las versiones ni la carga real del canal. Es una orientación, no una medida. | FR-WIFI-08 |
| D-57 | 2026-11-18 | M17: la ejecución remota usa el modelo *smbexec* (servicio por `svcctl` cuyo `binPath` es el propio comando con la salida redirigida a `C$`) en vez del PsExec clásico, que **suelta** un `PSEXESVC.exe` en el destino. Al ser una app Android no es razonable empotrar, firmar y soltar un binario de Windows (lo borraría cualquier EDR y añade superficie de confianza enorme); el modelo smbexec no sube ningún ejecutable y la única escritura remota es el fichero de salida que crea el propio comando. MS-SCMR se marshala con un códec NDR propio, como ya se hace con `srvsvc` (D-56); se reutiliza el transporte de tuberías (`RpcPipe`). | FR-INT-24 |
| D-53 | 2026-11-18 | M14: IPP, DNS y NFS son comprobaciones sin cliente interactivo propio: su resultado se ve en la ficha del dispositivo (sección de comprobaciones) y en los hallazgos. IPP ya tiene el botón web (631) y no hay nada que hacer a mano con DNS o NFS que la ficha no muestre. | FR-INT-18..20 |
| D-51 | 2026-11-18 | M13: SSH con la librería JSch (fork de mwiede, BSD-3-Clause, sin dependencias). Implementar SSH a mano no es razonable (criptografía e intercambio de claves). Si Android no ofrece `curve25519`/`ed25519`, JSch negocia `ecdh-sha2-nistp256`, `ecdsa` o `rsa-sha2-256`. Telnet se implementa a mano. | FR-INT-17 |
| D-48 | 2026-11-17 | M9: el rango de escaneo pasa a ser un `AddressScope` (bloque CIDR o rango de direcciones) para admitir tramos de segmentos /24 que no forman un bloque CIDR. La clave del historial sigue siendo la /24 o la subred por defecto, para que elegir otros segmentos no cree otra red en el historial. | FR-NET-02, §9.1 |

### 11.2 Preguntas abiertas
Ninguna. Las nuevas preguntas se añaden aquí y, al resolverse, pasan al registro de decisiones.

---

## 12. Hitos

| Hito | Contenido | Entregable verificable |
|---|---|---|
| **M0 — Esqueleto** | Proyecto multimódulo `com.wgnetaudit.app`, fichero LICENSE (texto completo de la GPL-3.0), comprobación de cabeceras SPDX y de licencias de dependencias en CI, CI (build + lint + tests + APK release firmado), tema, navegación, DI, Room cifrado, pantalla de red actual (FR-NET-01/02) | APK que muestra la red actual |
| **M1 — Descubrimiento** | ICMP (3 implementaciones), TCP ping, mDNS, SSDP, NBNS, PTR, orquestador con Flow, lista de hosts en vivo | Lista de hosts correcta en el laboratorio |
| **M2 — Puertos** | TCP connect scan, sondas UDP incluida SNMP `public` (FR-PORT-06), perfiles, timeout adaptativo, cancelación, FGS (checkpoints movidos a M5, D-13) | Top 100/1000 en una /24 dentro de NFR-01 |
| **M3 — Fingerprinting** | Motor de sondas, base de firmas v1 (~150 firmas de productos domésticos), TLS, inferencia de dispositivo | ≥ 90 % de servicios del laboratorio identificados con producto+versión |
| **M4 — Vulnerabilidades** | NVD/KEV/EPSS, resolución CPE, caché, rate limiter, API key | CVEs correctos para los servicios vulnerables del laboratorio |
| **M5a — Hallazgos** | Auditoría Wi-Fi, motor de reglas, puntuación, detalle de hallazgos, riesgos aceptados | Hallazgos y nota en un escaneo real |
| **M5b — Historial e informes** | Persistencia de resultados, historial/diff, inventario y dispositivos nuevos, checkpoints reanudables, PDF/JSON | Auditoría completa extremo a extremo |
| **M6 — Endurecimiento** | Fuzzing de parsers, accesibilidad, i18n, matriz de dispositivos, rendimiento | Release candidate 1.0 |
| **M7 — Interacción** | Resolvedor de servicios interactivos, web en el navegador, clientes FTP, RTSP (con vídeo) y SNMP (FR-INT) | Abrir la web del router, navegar un FTP, ver una cámara y leer SNMP desde el detalle del dispositivo |
| **M8 — Más clientes** | **UPnP IGD** (redirecciones de puertos del router), **MQTT** (escuchar temas) y **ONVIF** (información de la cámara y URL RTSP real) (FR-INT-07..09) | Ver las redirecciones del router, escuchar un broker MQTT y abrir el vídeo de una cámara ONVIF desde el detalle del dispositivo |
| **M9 — Segmentos y más clientes** | Selector de segmentos /24 en redes grandes (FR-NET-02); clientes **NetBIOS**, **mDNS**, **Google Cast**, **Shelly** y **ESPHome** (FR-INT-10..14) | Elegir segmentos en una red /16 y consultar NetBIOS, mDNS, Cast, Shelly y ESPHome desde el detalle del dispositivo |
| **M10 — Comprobaciones automáticas** | Las consultas de solo lectura sin credenciales (UPnP IGD, Shelly, ESPHome, ONVIF, NetBIOS, Cast) se ejecutan en el escaneo y generan hallazgos, nota e informe (FR-INT-16) | Un escaneo de la red de pruebas muestra como hallazgos las redirecciones UPnP delicadas, el Shelly sin contraseña y los ESPHome sin cifrar |
| **M12 — Redes cercanas y resumen por fase** | Pantalla de redes Wi-Fi cercanas con colores para abiertas y guardadas y opción de conectar (FR-WIFI-07); cifra por fase en el progreso del escaneo (FR-PORT-07) | Ver las redes cercanas, conectarse a una y ver las cifras de cada fase al terminar un escaneo |
| **M13 — Terminal Telnet y SSH** | Terminal de línea para Telnet (cliente propio) y SSH (JSch) desde el detalle del dispositivo (FR-INT-17) | Abrir una línea de comandos en un equipo con Telnet y en otro con SSH |
| **M14 — Comprobaciones IPP, DNS y NFS** | Nuevas comprobaciones automáticas: impresoras IPP (FR-INT-18), DNS del router (FR-INT-19) y NFS/rpcbind (FR-INT-20), con sus reglas y la búsqueda de CVEs del firmware de la impresora y del servidor DNS | Un escaneo muestra el modelo y firmware de la impresora, la versión y las protecciones del DNS del router y los recursos NFS exportados |
| **M15 — Terminal TCP, Wake-on-LAN y Wi-Fi** | Terminal TCP genérico (FR-INT-21), Wake-on-LAN desde la ficha y el inventario (FR-INT-22), mapa de canales (FR-WIFI-08) y nota de aislamiento de clientes (FR-WIFI-06) | Abrir un terminal TCP en cualquier puerto, encender un equipo apagado desde el inventario y ver el canal recomendado |
| **M16 — Cliente SMB** | Carpetas compartidas por SMB 2/3 con usuario o invitado: recursos, navegación de solo lectura, vista previa y descarga (FR-INT-23) | Entrar en un NAS o un PC Windows, ver sus recursos y descargar un fichero |
| **M17 — Ejecución remota de administración** | Desde una sesión SMB de admin sobre Windows, ejecutar comandos por `svcctl` (MS-SCMR, modelo smbexec sin binario soltado), con confirmación por comando, aviso de EDR, registro de auditoría y limpieza garantizada (FR-INT-24, D-57) | Ejecutar `whoami` y `ipconfig` en un PC Windows con credenciales de admin, ver la salida y comprobar que no queda ningún servicio ni fichero |
| **M11 — Más clientes (propuesta)** | Candidatos pendientes: **Plex** (`/identity`), **Home Assistant** (versión y proveedores de autenticación), Redis, memcached, Docker API y VNC ya generan hallazgos en la identificación de servicios; IPP, DNS y NFS pasan a M14 | A decidir |

---

## 13. Glosario
- **CPE**: Common Platform Enumeration, identificador estandarizado de producto/versión usado por NVD.
- **CVE / CVSS**: identificador de vulnerabilidad / puntuación de gravedad.
- **KEV**: catálogo de CISA de vulnerabilidades con explotación activa conocida.
- **EPSS**: probabilidad estimada de que una CVE sea explotada en los próximos 30 días (FIRST).
- **TCP connect scan**: escaneo que completa el handshake TCP mediante la API normal de sockets (no requiere privilegios).
- **TCP ping**: usar un intento de conexión TCP (respuesta SYN/ACK o RST) para saber si un host está vivo.
