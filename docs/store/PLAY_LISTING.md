# Borrador de la ficha de Google Play

## Datos básicos
- **Nombre (máx. 30):** WGnetAudit
- **Categoría:** Herramientas
- **Etiquetas:** seguridad de red, Wi-Fi
- **Correo de contacto:** wgnetaudit@gmail.com
- **Política de privacidad (URL):** publica `PRIVACY_POLICY.md` (p. ej. GitHub Pages, o el enlace raw/blob del repo) y pega la URL
- **Sitio web / código fuente:** https://github.com/whitegollum/AndroidScanner

## Descripción corta (máx. 80)
Audita la seguridad de tu red Wi-Fi: dispositivos, puertos y vulnerabilidades.

## Descripción larga
WGnetAudit te ayuda a revisar la seguridad de tu red Wi-Fi doméstica, sin root y sin cuentas.

**Qué hace**
- Descubre los dispositivos conectados a tu red (mDNS, SSDP, NetBIOS y más).
- Escanea puertos TCP/UDP e identifica servicios y versiones.
- Busca vulnerabilidades conocidas (NVD, CISA KEV y EPSS) y las convierte en hallazgos explicados, con una nota de A a F.
- Audita el Wi-Fi: cifrado, WPS, redes gemelas y mapa de canales.
- Guarda un historial cifrado, compara escaneos y mantiene un inventario con aviso de dispositivos nuevos.
- Exporta informes en PDF y JSON.
- Incluye herramientas de diagnóstico para los servicios que encuentres: navegador web, FTP, SSH/Telnet, SMB, RTSP, SNMP, MQTT, ONVIF y más.

**Privacidad**
- Todo se queda en tu dispositivo, en una base de datos cifrada.
- Sin publicidad, sin analítica y sin copias en la nube.
- El permiso de ubicación solo sirve para que Android permita leer el nombre de la red Wi-Fi; la app no te localiza.

**Uso responsable**
WGnetAudit es una herramienta de diagnóstico y auditoría. Úsala solo en redes y dispositivos que sean tuyos o para los que tengas autorización. La app te pide confirmarlo antes de escanear.

**Software libre**
Licencia GPL-3.0-or-later. Código fuente: https://github.com/whitegollum/AndroidScanner

## Materiales gráficos pendientes
- Icono 512×512 PNG (el actual es `ic_launcher.xml`; hay que exportarlo)
- Gráfico de funciones 1024×500
- Mínimo 2 capturas de móvil (pantalla "Mi red", escaneo en vivo, hallazgos, mapa de canales)

## Declaraciones de la consola (respuestas sugeridas; verifícalas antes de enviar)
- **Seguridad de los datos:** no se recopilan ni comparten datos con terceros; datos cifrados en reposo; el usuario puede borrarlos. Las consultas a NVD/EPSS/KEV llevan solo producto y versión de software, sin identificadores de usuario. Si Play pregunta, decláralo como datos procesados de forma efímera y sin vincular al usuario.
- **Anuncios:** no contiene anuncios.
- **Público objetivo:** 18 años o más (no dirigida a niños).
- **Clasificación de contenido:** utilidad, sin contenido sensible.
- **Servicio en primer plano (tipo `dataSync`):** "Ejecuta escaneos de red largos iniciados por el usuario; muestra una notificación mientras corre y se detiene al terminar o cancelar." Adjunta un vídeo corto mostrando la función.
- **Permiso de ubicación (`ACCESS_FINE_LOCATION`/`COARSE`):** "Necesario en Android para leer el SSID/BSSID y los resultados del escaneo Wi-Fi para auditar la red. No se obtiene ni se guarda la posición del usuario." Adjunta vídeo mostrando la explicación previa en la app.
- **Prueba cerrada:** si la cuenta es personal nueva, 12 testers durante 14 días antes de producción.

## Texto de notas de la versión (es-ES)
Primera publicación en Google Play: descubrimiento de dispositivos, escaneo de puertos, búsqueda de vulnerabilidades, auditoría Wi-Fi, historial cifrado e informes PDF/JSON.
