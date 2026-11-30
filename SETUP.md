# Instalación y alta / Installation and enrollment

Usa los archivos y las huellas de la misma [versión firmada](https://github.com/VoxyWatch/voxywatch-node/releases). / Use the files and digests from the same signed release.

## Español

1. **Prepara un equipo dedicado.** El primer perfil probado en una instalación
   limpia es Debian 13 `x86_64`, con Python 3.13, PostgreSQL 17 y TimescaleDB.
   Necesitas systemd, `gpgv` y el driver PostgreSQL de Python para HEP. El
   instalador no actualiza el sistema ni convierte una máquina con Portal.
2. **Instala con firma.** Coloca el paquete y su firma en un directorio privado
   de root. Toma los cinco valores del siguiente comando de la release:

```sh
sudo bash tools/install-cluster-node.sh --fresh-local /root/voxywatch-node-assets \
  "$VERSION" "$ARCH" "$SOURCE_COMMIT" "$ARCHIVE_SHA256" "$SIGNATURE_SHA256"
```

   El resultado `INSTALLED_NOT_CONFIGURED` confirma los archivos, no la captura.
   Nodo y HEP quedan apagados. No repitas una instalación parcial.
3. **Vincula el sitio.** Prepara PostgreSQL local dedicado. Genera la clave en
   el Nodo; sólo el CSR sale hacia quien firma. El administrador de Matrix
   aprueba el alta y asigna el tráfico. No compartas el token ni la clave
   privada por correo, chat o tickets.
4. **Verifica una llamada real autorizada.** Revisa **Configuración → Nodos**
   y busca la llamada en Matrix. Si no aparece, comprueba por separado la
   recepción, el procesamiento local y la confirmación remota.

| Conexión | Qué abrir |
| --- | --- |
| SBC o sonda → Nodo | Puerto HEP y transporte acordados, sólo desde emisores permitidos. |
| Nodo → Matrix | Puerto TCP HTTPS con TLS mutuo definido por el administrador. |
| Herramientas → PostgreSQL | Nada en la red. Usa el socket Unix local. |

Activa HEP después de revisar el filtro de red y la política del sitio.
El certificado no asigna tráfico por sí solo. No dupliques las mismas
llamadas en dos nodos.

### Qué acordar con el administrador de Matrix

- Nombre del sitio, dominio de captura y URL HTTPS de Matrix, incluidos DNS y puerto.
- Una base local PostgreSQL 17 dedicada, con TimescaleDB y autenticación por
  socket Unix. Con el perfil local aprobado, `sudo bash tools/init-cluster-node-db.sh --preflight`
  comprueba los prerrequisitos sin inicializar nada. Si hay una base o un
  perfil anterior, no los borres para pasar el preflight.
- Un canal privado para el CSR, el certificado público y la invitación de un
  solo uso. **Configuración → Nodos** muestra el estado y la guía; no firma ni
  aprueba nuevos certificados. El primer alta requiere al administrador de Matrix.
- Un emisor HEP autorizado y una llamada sintética. Confirma que la llamada llega
  al Nodo, aparece en Matrix y que el último dato avanza antes de mover tráfico.

## English

1. **Prepare a dedicated host.** The first profile tested on a clean system
   is Debian 13 `x86_64` with Python 3.13, PostgreSQL 17 and TimescaleDB.
   You need systemd, `gpgv` and the Python PostgreSQL driver for HEP.
   The installer does not upgrade the OS or convert a Portal installation.
2. **Verify and install.** Put the package and signature in a private,
   root-owned directory. Set the five values in the command above from the
   intended release. `INSTALLED_NOT_CONFIGURED` confirms file installation
   only. Node and HEP remain inactive. Do not retry over a partial install.
3. **Enroll the site.** Prepare dedicated local PostgreSQL. Generate the
   key on the Node and send only the CSR to the signer. The Matrix
   administrator approves enrollment and assigns traffic. Never share
   tokens or private keys by email, chat or support ticket.
4. **Verify an authorized test call.** Open **Settings → Nodes**, then find
   the call in Matrix. If it is missing, check ingress, local processing
   and remote acknowledgement separately.

Open only the agreed HEP port and transport from approved senders, and
the configured TCP HTTPS port with mutual TLS from Node to Matrix.
PostgreSQL stays on a local Unix socket. Do not enable HEP before
reviewing the site policy and network filter, or mirror the same calls
into two nodes.

### What to agree with your Matrix administrator

- Site name, capture domain and Matrix HTTPS URL, including DNS and port.
- A dedicated local PostgreSQL 17 database, with TimescaleDB and Unix-socket
  authentication. With the local profile approved, `sudo bash tools/init-cluster-node-db.sh --preflight`
  checks prerequisites without initializing anything. Do not delete existing data
  or profiles to pass the preflight.
- A private channel for the CSR, public certificate and one-time invitation.
  **Settings → Nodes** shows status and guidance; it does not sign or approve
  certificates. Initial enrollment requires the Matrix administrator.
- An approved HEP sender and a synthetic test call. Check that the call reaches
  Node, appears in Matrix and advances the last-data timestamp before moving traffic.
