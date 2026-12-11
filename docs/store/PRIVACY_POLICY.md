# Política de privacidad de WGnetAudit

Última actualización: 2026-12-12

WGnetAudit es una aplicación de código abierto (GPL-3.0-or-later) para auditar la seguridad de redes Wi-Fi propias o autorizadas. Código fuente: https://github.com/whitegollum/AndroidScanner

**Resumen:** WGnetAudit no tiene cuentas, no incluye publicidad ni analítica y no envía los resultados de tus escaneos a ningún servidor del desarrollador. Los datos se quedan en tu dispositivo.

## 1. Datos que la app trata

| Dato | Para qué | Dónde se guarda |
|---|---|---|
| Dispositivos de tu red (IP, MAC, nombre, fabricante, puertos y servicios detectados) | Mostrar el escaneo, el inventario y los hallazgos | Solo en tu dispositivo, en una base de datos cifrada (SQLCipher). La clave se protege con Android Keystore |
| Nombre (SSID) y BSSID de la red Wi-Fi conectada y de las redes cercanas | Auditar la seguridad del Wi-Fi (cifrado, WPS, redes gemelas) | Solo en tu dispositivo |
| Ajustes (puertos, velocidad, clave de la API de NVD si la introduces) | Configurar la app | Solo en tu dispositivo |
| Informes PDF/JSON | Solo si tú los exportas | En la ubicación que elijas |

## 2. Permiso de ubicación

Android exige el permiso de ubicación para leer el SSID/BSSID de la red Wi-Fi y los resultados del escaneo Wi-Fi. WGnetAudit lo usa **únicamente** para eso. No obtiene tu posición geográfica, no la guarda y no la envía. El permiso se pide en contexto, cuando usas una función que lo necesita, y la app funciona sin concederlo con funciones reducidas.

## 3. Conexiones a Internet

La app solo contacta con servicios externos para consultar vulnerabilidades conocidas, siempre por HTTPS:

- NVD (NIST): `services.nvd.nist.gov`
- CISA KEV: `www.cisa.gov`
- EPSS (FIRST): `api.first.org`

Estas consultas contienen el nombre y la versión del software detectado (por ejemplo, un producto y su versión), **no** direcciones IP, MAC ni nombres de tu red. Estos servicios pueden registrar tu dirección IP pública según sus propias políticas. Si introduces una clave de API de NVD, se envía a NVD en esas consultas.

El resto del tráfico (descubrimiento, escaneo de puertos, clientes FTP, SSH, Telnet, SMB, RTSP, etc.) va solo a dispositivos de tu red local, a los que tú decides conectarte.

## 4. Lo que no hacemos

- No vendemos ni compartimos datos con terceros.
- No hay publicidad, rastreadores ni SDK de analítica.
- No hay copias de seguridad en la nube: la app las excluye (`allowBackup=false` y reglas de extracción de datos).
- No recopilamos datos de menores ni está dirigida a ellos.

## 5. Notificaciones y servicio en primer plano

Los escaneos largos se ejecutan en un servicio en primer plano con una notificación visible, para que Android no los interrumpa. No se usa para otro fin.

## 6. Conservación y borrado

Los datos permanecen en tu dispositivo hasta que los borres en Ajustes > Borrar datos o desinstales la app. Los informes exportados son tuyos y se gestionan fuera de la app.

## 7. Uso responsable

Escanea únicamente redes y dispositivos propios o para los que tengas autorización expresa. Eres responsable del uso que hagas de la app.

## 8. Cambios y contacto

Si esta política cambia, se actualizará aquí con una nueva fecha. Contacto: **wgnetaudit@gmail.com**
