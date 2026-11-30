# Instalación y alta / Installation and enrollment

[Español](#español) · [English](#english) · [Firewall](#firewall) · [Versiones firmadas / Signed releases](https://github.com/VoxyWatch/voxywatch-node/releases)

~~~mermaid
flowchart LR
  S["SBC / Capture Agent"] -->|"HEP SIP"| N["Node / Nodo"]
  N -->|"CDRs · HTTPS + mTLS"| M["Central Portal / Matriz"]
  A["Operator / Operador"] -->|"HTTPS"| M
~~~

## Español

1. **Prepara una máquina dedicada.** Para el paquete de Nodo 5.0.0, usa Debian
   13 `x86_64`, Python 3.13, PostgreSQL 17 con TimescaleDB, systemd, `gpgv`
   y el driver PostgreSQL de Python para HEP. No uses un servidor con Portal.
   Acuerda con el administrador de la matriz el sitio, las fuentes SIP, la URL
   HTTPS y el puerto antes de conectar tráfico.
2. **Instala con firma.** Obtén el repositorio oficial completo y abre su
   directorio raíz: el instalador usa la clave y herramientas incluidas. Guarda
   el paquete y su firma `.asc` en el directorio privado de root que se muestra
   abajo; define las cinco variables con la tabla de la misma release:

~~~sh
sudo bash tools/install-cluster-node.sh --fresh-local /root/voxywatch-node-assets \
  "$VERSION" "$ARCH" "$SOURCE_COMMIT" "$ARCHIVE_SHA256" "$SIGNATURE_SHA256"
~~~

   El instalador comprueba las huellas y firma. `INSTALLED_NOT_CONFIGURED`
   significa que los archivos están instalados; Nodo y HEP siguen apagados.
   Si la instalación se interrumpe, no la repitas sobre el estado parcial.
3. **Vincula el sitio.** Con la base local dedicada y el perfil aprobado,
   `sudo bash tools/init-cluster-node-db.sh --preflight` revisa los requisitos sin
   inicializar datos. El administrador de la matriz coordina el alta, la confianza
   TLS, la invitación de un solo uso y la asignación de tráfico. Genera la clave
   privada en el Nodo; comparte únicamente el CSR con quien firma. La pantalla
   **Configuración → Nodos** muestra el estado y la guía; no emite certificados.
4. **Habilita y comprueba.** Con el alta y la asignación confirmadas, habilita
   el perfil de captura acordado. Haz una llamada de prueba autorizada. En
   **Configuración → Nodos**, verifica sitio, estado y último dato; luego
   busca esa llamada en la matriz. Si no aparece, comprueba por separado
   la recepción HEP, el procesamiento local y la entrega remota.

## English

1. **Prepare a dedicated host.** For the 5.0.0 Node package, use Debian 13
   `x86_64`, Python 3.13, PostgreSQL 17 with TimescaleDB, systemd, `gpgv` and
   the Python PostgreSQL driver for HEP. Do not use a host with Portal already
   installed. Agree on the site, SIP sources, HTTPS URL and port with the
   Matrix administrator before directing traffic.
2. **Verify and install.** Obtain the complete official repository and run the
   command above from its root; the installer uses the bundled key and helpers.
   Place the archive and matching `.asc` in the private root-owned directory.
   Set all five variables from the same signed release. The installer checks
   both digests and the signature. `INSTALLED_NOT_CONFIGURED` confirms file
   installation; Node and HEP remain inactive. Do not retry over a partial install.
3. **Enroll the site.** With a dedicated local database and an approved profile,
   run `sudo bash tools/init-cluster-node-db.sh --preflight` to check prerequisites
   without initializing data. The Matrix administrator coordinates enrollment,
   TLS trust, the one-time invitation and traffic assignment. Generate the
   private key on the Node; send only the CSR to the signer. **Settings → Nodes**
   shows status and guidance; it does not issue certificates.
4. **Enable and verify.** After enrollment and assignment are confirmed, enable
   the agreed capture profile. Make an authorized test call, then check site,
   status and last-data time in **Settings → Nodes** and find the call in Matrix.
   If it is missing, check HEP ingress, local processing and remote delivery separately.

## Firewall

| Origen → destino / From → to | Protocolo y puerto / Protocol and port |
| --- | --- |
| SBC / Capture Agent → Nodo / Node | Puerto y transporte del receptor HEP; sólo emisores autorizados. / Configured HEP port and transport; approved senders only. |
| Nodo / Node → Matriz / Matrix | HTTPS con TLS mutuo, puerto TCP de la URL (443 si se omite). / HTTPS with mutual TLS, TCP port from the URL (443 if omitted). |
| Operador / Operator → Portal | HTTPS de administración; limita a la red de gestión. / Management HTTPS; restrict to the management network. |
| Nodo / Node → base local / local database | Socket Unix; no abras un puerto de red. / Unix socket; no network port. |

El Nodo envía CDR derivados de SIP, no grabaciones. No dupliques el tráfico
entre nodos. Tras un corte, revisa la antigüedad de la cola y del último dato
recibido antes de aumentar el tráfico. No compartas claves ni invitaciones
por correo, chat o tickets.

Node sends SIP-derived CDRs, not recordings. Do not mirror the same traffic
into multiple nodes. After an outage, check queue age and the latest received
data before increasing traffic. Do not share keys or invitations by email,
chat or support ticket.
