# VoxyWatch Node

[Español](#español) · [English](#english)

[Guía de instalación / Setup guide](SETUP.md)

[Paquete firmado y huellas / Signed package and digests](https://github.com/VoxyWatch/voxywatch-node/releases)

[Topologías de VoxyWatch / VoxyWatch deployment options](https://github.com/VoxyWatch/publish/blob/main/FEATURES.md#deployment) · [Firewall](SETUP.md#firewall)

## Español

Un nodo captura y procesa tráfico en su sitio. Si se interrumpe el enlace, conserva lo admitido dentro de su límite local y lo sincroniza al reconectar. La matriz sigue siendo el portal donde consultas las llamadas. No necesitas instalar otro portal en el nodo.

### Antes de empezar

- Usa una máquina dedicada con Linux y systemd. Comprueba en la release la arquitectura y la versión de Python indicada; también necesitas `gpgv`.
- Descarga el paquete y su firma juntos. Usa las huellas y el commit que aparecen en la release; no sustituyas esos valores por huellas calculadas de archivos de origen desconocido.
- El instalador sólo prepara los archivos de un nodo nuevo. No sobrescribe un Portal ni arranca el Nodo o HEP. Prepara el PostgreSQL local dedicado y acuerda con el administrador de la matriz el alta del sitio antes de habilitar captura.

### Instalación en tres pasos

1. **Instala.** En las notas de la versión, confirma que el paquete de nodo es compatible con tu matriz, tu Linux y tu arquitectura. Usa sólo el instalador oficial firmado. No uses el instalador del portal completo para preparar un equipo exclusivamente como nodo.
2. **Vincula.** En el portal abre **Configuración → Nodos**. Usa la dirección de la matriz y el método de alta que indique la guía de tu versión. Una IP no acredita la identidad del nodo. No compartas invitaciones, contraseñas, certificados privados ni claves en un ticket.
3. **Verifica.** En **Nodos**, revisa el sitio, la versión y la hora del último dato. Haz una llamada de prueba autorizada y búscala en la matriz. Que el equipo aparezca conectado no significa que la llamada ya esté disponible.

Si atraviesas un firewall, abre únicamente los puertos que indique la guía de tu versión. No publiques PostgreSQL en Internet. Si el enlace cae, revisa la antigüedad del dato, la cola y el límite local antes de activar otra fuente: duplicar el mismo tráfico en dos nodos no es una forma de corregir el atraso.

En operación, acuerda quién renovará el certificado de cada nodo antes de que venza. Si el alta o un relevo no se confirma, consulta primero el estado en la matriz; no reenvíes una invitación a ciegas.

Para pedir ayuda, indica la versión del nodo y la matriz, el sistema operativo y la hora con zona horaria en que empezó el problema. Comparte el diagnóstico saneado; evita números telefónicos o trazas sin autorización.

## English

A node captures and processes traffic at its site. If the link goes down, the node keeps admitted data up to its local limit and synchronizes when the link returns. The matrix is still the portal you use to look up calls. A node does not need its own portal.

### Before you start

- Use a dedicated Linux host with systemd. Check the release for the supported architecture and Python version; you also need `gpgv`.
- Download the package and signature together. Use the fingerprints and source commit in the release notes; do not substitute hashes from files of unknown origin.
- The installer lays down files for a new node only. It does not overwrite Portal or start Node or HEP. Prepare dedicated local PostgreSQL and agree on site enrollment with your matrix administrator before enabling capture.

### Setup in three steps

1. **Install.** Check the release notes for a node package that matches your matrix, Linux distribution and architecture. Use only the official signed installer. Do not use the full portal installer for a node-only host.
2. **Enroll.** In the portal, open **Settings → Nodes**. Use the matrix address and the enrollment method documented for your version. An IP address does not prove node identity. Never share invitations, passwords, private certificates or keys in a support ticket.
3. **Verify.** Under **Nodes**, check the site, version and last data timestamp. Place an authorized test call and find it in the matrix. A connected node does not prove that the call is already available.

If a firewall sits between hosts, open only the ports listed for your version. Do not expose PostgreSQL to the internet. After a link failure, check data age, queued work and the local limit before adding another source. Sending the same traffic to two nodes does not fix a backlog.

Assign an owner to renew each node certificate before it expires. If a request to enroll or replace a certificate was not confirmed, inspect the matrix before sending anything again.

When requesting help, include the node and matrix versions, the operating system, and the approximate time with its time zone. Share sanitized diagnostics, not phone numbers or unauthorized traces.
