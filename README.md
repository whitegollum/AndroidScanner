# WGnetAudit

Auditoría de seguridad de redes Wi-Fi domésticas para Android: dispositivos conectados, puertos abiertos,
identificación de servicios y vulnerabilidades conocidas. Funciona sin root.

La especificación es la fuente de verdad del proyecto: [specs/SPEC.md](specs/SPEC.md).

## Estado

**v1.0.0** (hitos M0–M6). La app descubre los dispositivos de tu red Wi-Fi, escanea sus puertos,
identifica el software, busca vulnerabilidades conocidas (NVD, CISA KEV, EPSS) y lo convierte en
hallazgos explicados con una nota A–F. Guarda el historial cifrado, compara escaneos, mantiene un
inventario con aviso de dispositivos nuevos, reanuda escaneos interrumpidos y exporta informes PDF/JSON.

Pendiente: prueba manual con TalkBack y en más móviles (D-38, D-40).

## Requisitos para compilar

- JDK 17 o superior
- Android SDK con `platforms;android-37.0` y `build-tools;36.1.0`
  (compileSdk 37, targetSdk 36, minSdk 29)
- Un `local.properties` con `sdk.dir=...`, o la variable `ANDROID_HOME`

## Comandos

```bash
./gradlew assembleDebug
```

```bash
./gradlew test testDebugUnitTest
```

```bash
./gradlew checkSpdxHeaders lintDebug :app:licenseeRelease
```

Los tests instrumentados (base de datos cifrada) necesitan un dispositivo o emulador:

```bash
./gradlew connectedDebugAndroidTest
```

## Módulos

| Módulo | Contenido |
|---|---|
| `:app` | Activity, navegación, DI raíz, pantalla "Acerca de" |
| `:core:common` | Utilidades IPv4/CIDR y rangos auditables (Kotlin puro) |
| `:core:model` | Modelo de dominio y política de elegibilidad de escaneo (Kotlin puro) |
| `:core:data` | Room cifrado con SQLCipher, clave protegida por Android Keystore |
| `:core:ui` | Tema Material 3 y componentes compartidos |
| `:net:platform` | Estado de red y Wi-Fi, ICMP por ping socket y bloqueo multicast (APIs de Android) |
| `:scan:discovery` | Descubridores: TCP ping, mDNS, SSDP, NetBIOS, PTR, ICMP alternativos y sus códecs (Kotlin puro) |
| `:scan:ports` | Escáner TCP connect, sondas UDP, códec SNMP y catálogo de puertos (Kotlin puro) |
| `:scan:fingerprint` | Identificación de servicios: base de firmas, sondas, análisis TLS con ClientHello propio (Kotlin puro) |
| `:intel:vulndb` | Clientes NVD/KEV/EPSS, límite de peticiones, evaluación de versiones afectadas y caché (Kotlin puro) |
| `:intel:rules` | Motor de reglas, auditoría Wi-Fi y nota de seguridad (Kotlin puro) |
| `:scan:engine` | Orquestador del descubrimiento y controlador del escaneo (Kotlin puro) |
| `:feature:home` | Pantalla "Mi red", confirmación de autorización, redes Wi-Fi cercanas y mapa de canales |
| `:feature:scan` | Escaneo en vivo, hallazgos, historial, comparación, inventario (con Wake-on-LAN) e informes |
| `:feature:settings` | Ajustes: puertos, velocidad, SNMP, clave NVD, borrar datos |
| `:feature:interact` | Interacción con servicios: web en el navegador y clientes FTP, RTSP (con vídeo), SNMP, MQTT, UPnP IGD, ONVIF, NetBIOS, mDNS, Google Cast, Shelly, ESPHome, terminal Telnet/SSH/TCP y carpetas compartidas SMB |
| `:interact:clients` | Resolvedor de servicios interactivos y sus clientes, con HTTP, XML, JSON y protobuf mínimos propios (JVM); SSH con JSch (BSD-3-Clause); SMB con smbj (Apache-2.0) y DCE/RPC propio para listar recursos; comprobaciones de impresoras IPP, DNS del router y NFS/rpcbind |

La configuración común de los módulos está en los convention plugins de `build-logic/`.

## Base de firmas

`scan/fingerprint/src/main/resources/.../services.v1.json` se genera con:

```bash
python tools/gen_signatures.py
```

Cada firma lleva un ejemplo que el script y los tests comprueban. Es una base propia: no deriva de Nmap.

## Firma de release

El APK release se firma si hay credenciales; nunca se guardan en el repositorio.

- **Local:** crea `keystore.properties` en la raíz (está en `.gitignore`) con `storeFile`, `storePassword`,
  `keyAlias` y `keyPassword`.
- **CI:** al publicar una etiqueta `v*`, el workflow usa los secretos `WG_KEYSTORE_BASE64`,
  `WG_KEYSTORE_PASSWORD`, `WG_KEY_ALIAS` y `WG_KEY_PASSWORD`, y publica el APK con su SHA-256.

## Licencia

Copyright (C) 2026 WGnetAudit contributors.

Este programa es software libre: puedes redistribuirlo y/o modificarlo según los términos de la
GNU General Public License publicada por la Free Software Foundation, versión 3 o (a tu elección)
cualquier versión posterior. Ver [LICENSE](LICENSE).

Cada fichero fuente lleva la cabecera `SPDX-License-Identifier: GPL-3.0-or-later`
(lo comprueba `./gradlew checkSpdxHeaders`), y `:app:licenseeRelease` rechaza dependencias con licencias
no permitidas.
