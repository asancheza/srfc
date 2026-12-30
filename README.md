# srfc

Inventario de superficie externa en una CLI local, sin dependencias de runtime.
Requiere Python 3.11 o posterior. Genera `report.html`, `report.json` e
`ip-inventory.csv`.

Web y documentacion: [GitHub Pages](https://alejandrosanchezacosta.com/srfc/),
generadas desde `docs/`.
La demo publica es enteramente sintetica; no publica informes de objetivos.
Para construirla sin acceso a red: `python3 scripts/build_site.py`.
El sitio estatico no ejecuta escaneos ni envia el dominio del generador de
comandos; la CLI se ejecuta localmente.

## Uso

Desde esta carpeta, sin instalar nada:

```sh

Para descubrimiento autorizado ampliado:

```sh
python3 -m srfc your-domain.example --active --authorized \
  --recon-wide --nmap --company -o report-wide
```

`--recon-wide` combina una lista incorporada de subdominios habituales con 30
puertos TCP comunes, autoriza activos en los subdominios resueltos y mantiene
Nmap acotado a endpoints abiertos. No sustituye un escaneo completo de puertos:
usa una superficie representativa para reducir ruido y carga.sh

Para correlacionar versiones de paquetes con OSV:

```sh
python3 -m srfc your-domain.example --active --authorized \
  --recon-wide --nmap --cve -o report
```

`--cve` solo consulta productos para los que srfc puede construir una identidad
segura de paquete/ecosistema. Actualmente admite OpenSSH con revisiones Ubuntu
Jammy inferidas del banner. Cada resultado conserva `package_version_match`,
severidad del feed, referencia y aplicabilidad de componente. Un match no es
una vulnerabilidad explotable ni sustituye una comprobacion local del paquete.

Cada informe guarda `coverage` para red, web, DAST, verificacion y CVE, y puntua
hallazgos DAST en 0-100 segun riesgo, confianza y ocurrencias. Compara dos
ejecuciones con:

```sh
python3 -m srfc compare anterior/report.json nuevo/report.json \
  -o comparacion.json
```sh

También puedes importar inventario autorizado y hallazgos de otras herramientas:

```sh
python3 -m srfc import report.json \
  --cloud aws cloud-inventory.json \
  --sbom sbom.cdx.json \
  --findings zap zap-report.json \
  --findings nuclei nuclei.jsonl \
  --findings snyk snyk.json \
  --findings blackduck blackduck.json \
  -o informe-integrado
```

El importador acepta SBOM CycloneDX/SPDX y normaliza hallazgos de ZAP, Nuclei,
Snyk y Black Duck. `--cloud` mantiene proveedor, cuenta, región, tipo, imagen,
endpoints públicos y tags. Es inventario declarado: no consulta credenciales
cloud ni ejecuta cambios.

Para ownership:

```sh
python3 -m srfc compare anterior/report.json nuevo/report.json \
  --ownership owners.json -o comparacion.json
```

`owners.json` puede contener `{"sources":{"snyk":"team-app"},
"targets":{"https://api.example/":"team-api"},"exact":{"SNYK-123":"user"}}`.sh
python3 -m srfc --help
python3 -m srfc --version
python3 -m srfc tu-dominio.com -o informe
```

El segundo comando consulta certificados publicos en **crt.sh**, resuelve
direcciones y enriquece el inventario con Google Public DNS (DNS sobre HTTPS),
RIPEstat (ASN/prefijos anunciados) y RDAP (registro de redes). No conecta con
los servicios del objetivo. Los nombres se comparten con crt.sh, Google y el
resolvedor configurado; las IP con RIPEstat y los registros RDAP correspondientes.
Puedes desactivar crt.sh con `--no-ct` y el enriquecimiento con `--no-enrich`.

Solo sobre activos propios o con permiso:

```sh
python3 -m srfc tu-dominio.com --active --authorized -o informe
```

Por defecto comprueba TCP 80/443 **solo del dominio introducido**. Para autorizar
tambien los subdominios descubiertos:

```sh
python3 -m srfc tu-dominio.com --active --authorized --include-discovered \
  --ports 22,80,443,8080,8443 --max-hosts 200 -o informe
```

No uses literalmente los dominios de ejemplo: sustituyelos por los autorizados.
Acepta varios dominios/IP publicas separados por espacios. No acepta URL ni CIDR.
La autorizacion es una confirmacion del operador, no una prueba de propiedad.
Los subdominios delegados a terceros tambien necesitan permiso antes de incluirlos.

## Identificacion con Nmap

Nmap es opcional; se instala por separado (`brew install nmap` en macOS o
`sudo apt install nmap` en Debian/Ubuntu). No se requiere root para este modo.

```sh
python3 -m srfc tu-dominio.com --active --authorized --nmap \
  --ports 22,80,443,8080,8443 --nmap-timeout 60 -o informe
```

Primero realiza las comprobaciones TCP/HTTP/TLS nativas. Despues ejecuta Nmap
solo sobre los endpoints que encontro abiertos, deduplicados por IP/puerto.
Conserva las cabeceras, certificados y banners nativos; agrega servicio,
producto, version, CPE y fingerprint cuando Nmap los proporciona, junto con
metodo, confianza declarada por Nmap, comando, version del motor y tiempos.
Una conjetura de la tabla de puertos no se promueve a software identificado.

Usa TCP connect (`-sT`), `-sV --version-light`, IP numericas y `-Pn -n`.
No incluye UDP, deteccion agresiva `-A` ni selecciona scripts de vulnerabilidades.
`-sV` puede ejecutar scripts NSE de categoria `version` propios de Nmap.
Las sondas pueden enviar peticiones de protocolo, no solo leer banners;
no garantizan ausencia de efectos en servicios fragiles. Se conservan las
exclusiones de Nmap, incluido TCP 9100, y no se usa `--allports`.

Cada lote tiene hasta 64 puertos de una IP, con `--nmap-timeout` de 1 a 600
segundos y terminacion del proceso cinco segundos despues. Los fallos o
resultados incompletos generan advertencias y salida parcial, sin borrar
las observaciones TCP anteriores. No se conectan automaticamente nuevas IP
del enriquecimiento publico, historicas, MX/NS ni rangos.

Nmap ve la IP y puede identificar el virtual host por defecto o un proxy,
no la aplicacion del dominio. Su clasificacion SSL no valida la confianza
del certificado; esa comprobacion se conserva por separado en el motor nativo.
Versiones, CPE y pistas de SO son inferencias no verificadas, no hallazgos CVE.

Opcionalmente, `--wordlist etiquetas.txt` prueba nombres mediante DNS: una etiqueta
por linea (`www`, `api`, `staging`, etc.; admite comentarios con `#`). No incluye
una lista de fuerza bruta por defecto.

## Organizacion y contactos publicados

```sh
python3 -m srfc tu-dominio.com --company -o informe
python3 -m srfc tu-dominio.com --company-web -o informe
```

`--company` consulta RDAP del dominio (registrador, fechas, estados, DNSSEC)
y TXT de DMARC, MTA-STS y TLS-RPT. No conserva datos personales del registrante.
`--company-web` incluye lo anterior y realiza hasta cinco GET HTTPS por dominio
inicial: portada, `/.well-known/security.txt` y enlaces de contacto/about/privacy/legal
publicados en esas paginas. Es **lectura web activa**, aunque no escanea puertos;
requiere activacion explicita y el informe lo registra.

No sigue redirecciones, no visita otros hosts, no ejecuta JavaScript ni envia
formularios. Valida TLS y conecta solo con IP publicas comprobadas. Cada pagina
se limita a 512 KiB. Los fallos quedan en el informe; no se sortean bloqueos.
La identidad de la empresa se recoge de JSON-LD Organization/Corporation y es
autodeclarada, no una identidad legal verificada. Recoge titulo y descripcion
de pagina sin guardar el cuerpo completo.

Solo se conservan buzones de funcion publicados (`info@`, `support@`, `security@`,
etc.) con su URL de procedencia, sin probar si reciben correo. No se generan
direcciones, no se recolectan correos personales ni se extraen contactos de
redes sociales. Un registrador/proveedor de red no se presenta como la empresa.
Ausencia de resultados no significa ausencia de empresa, contactos o politicas.

Para disponer del comando `srfc` en un entorno virtual:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/srfc --help
```

## Descubrimiento web acotado

Solo con permiso explicito, y separado de Nmap y de `--company-web`:

```sh
python3 -m srfc tu-dominio.com --active --authorized --web -o informe
python3 -m srfc tu-dominio.com --active --authorized --web \
  --web-url https://tu-dominio.com/ -o informe
```

Hace GET dentro del origen exacto de cada URL, hasta 20 peticiones y 30 segundos.
Sigue solo redirecciones de ese mismo origen. Registra formularios con campo
password y referencias externas de login/SSO, sin visitarlas ni enviar formularios.
No ejecuta JavaScript: un login renderizado por una SPA puede no aparecer.
Omite rutas de logout, borrado, pago, registro y recuperacion. No exporta cuerpos,
valores de campos ni parametros de consulta.

## DAST local con OWASP ZAP

No hay inyeccion contra objetivos externos. El unico perfil activo es un
Juice Shop desechable, en redes Docker `--internal`, con ZAP y un proxy guardia.
Ni la API de ZAP ni el guardia se publican en el host; el control usa `docker exec`
hacia el loopback del contenedor. Requiere Docker y las imagenes locales
`ghcr.io/zaproxy/zaproxy:stable` y `bkimminich/juice-shop:latest`.

```sh
python3 -m srfc lab --authorized --profile broad -o informe-lab
python3 -m srfc lab --authorized --profile sqli-xss --max-requests 120 --seconds 60 -o informe-lab
```

Perfiles estrechos: `sqli` (regla 40018), `reflected-xss` (regla 40012) o
`sqli-xss`. Esos solo prueban `GET /rest/products/search?q=`, a 2 peticiones
por segundo, 10-300 peticiones y 10-180 segundos.

`broad` rastrea el mismo origen dentro del laboratorio, importa OpenAPI si el
objetivo la publica, puede lanzar el spider con navegador y activa reglas
in-band (inyeccion SQL, XSS, path traversal, XXE, redireccion, CRLF y
divulgacion) mas comprobaciones pasivas. Por defecto usa 800 peticiones y 600
segundos; el maximo es 2000 y 900. No activa ejecucion de comandos, callbacks
fuera de banda ni confirmacion de exploits. No extrae flags ni credenciales.
Una SPA autenticada o un fallo de logica de negocio puede seguir sin salir.
Una alerta de ZAP queda como no verificada; un 500 o una reflexion no se
convierten en vulnerabilidad confirmada. Ausencia de alertas no significa que
el objetivo sea seguro. Los informes de laboratorio no se publican.

Para evaluar una web publica que poseas o estes autorizado a comprobar:

```sh
python3 -m srfc zap https://app.example/ --authorized \
  --max-requests 300 --seconds 180 -o informe-zap
```

`srfc zap` acepta cualquier dominio HTTP(S) con direccion publica. Rechaza
origenes que mezclen direcciones publicas y privadas, no admite credenciales
embebidas en la URL y fija el contexto al esquema, host y puerto exactos. No se
amplia a subdominios ni se siguen destinos externos. Antes del escaneo, sigue
como maximo cinco redirecciones del mismo host o entre el apex y `www`, incluido
HTTP a HTTPS; rechaza la bajada de HTTPS a HTTP. La opcion `--authorized`
es obligatoria. La URL y sus subrutas son el alcance declarado; necesitas permiso
para ambas. Cada alerta conserva categoria, CWE/WASC cuando existen y una
remediacion sugerida. No se aplican cambios automaticamente. Se usan los mismos
limites y reglas in-band del perfil `broad`.

El descubrimiento web tambien lee `robots.txt`, `sitemap.xml`, `llms.txt` y
`llms-full.txt`. Extrae enlaces del mismo sitio o del alias `www`, registra las
redirecciones permitidas y muestra las URLs publicas encontradas. Rutas externas,
tokens de consulta y valores de formularios no se exportan.

Tambien descarga JavaScript del mismo origen, sin ejecutarlo, e identifica
endpoints usados por `fetch`, Axios, XHR y configuraciones de URL. Registra
formularios GET/POST y sus tipos de campo, pero no los envia. ZAP prioriza esos
endpoints, formularios GET, plantillas de login y rutas con parametros. Los
POST siguen clasificados como observaciones hasta disponer de una sesion y
payloads autorizados; nunca se generan credenciales ni operaciones destructivas.
`--web-max-pages` (10-200) y `--web-seconds` (10-300) ajustan el presupuesto.

Para verificar el estado autenticado de una cuenta de prueba que ya exista sin
ejecutar ZAP recursivo, crea un JSON privado y limita sus permisos:

```json
{
  "name": "QA test account",
  "environment": "test",
  "headers": {
    "Cookie": "session=<token-local>"
  },
  "validation": {
    "url": "https://app.example/account",
    "status": 200,
    "body_contains": "Account",
    "body_not_contains": "Sign in"
  }
}
```

```sh
chmod 600 auth-profile.json
python3 -m srfc verify https://app.example/ --authorized \
  --path /account --session-file auth-profile.json -o informe-verificacion
```

`verify` hace dos GET exactos por ruta, no sigue redirecciones y no envia
formularios. La sesion se valida antes y despues. Solo se permiten
`Authorization`, `Cookie`, cabeceras CSRF y `X-Srfc-Auth-*`; el informe guarda
unicamente sus nombres. El fichero debe pertenecer al usuario local y no puede
ser legible por grupo u otros. No se crean cuentas, no se envia login/registro,
y rutas de logout, borrado, pago, checkout y recuperacion quedan fuera. Usa solo
cuentas descartables y entornos de prueba.

El perfil puede incluir rutas observables sin ejecutar acciones:

```json
{
  "verification": {
    "authenticated_path": "/account",
    "mfa_path": "/account/mfa",
    "recovery_path": "/forgot-password"
  }
}
```

Para comparar objetos propios entre dos cuentas de prueba:

```sh
python3 -m srfc verify https://app.example/ --authorized \
  --path /account --session-file qa-a.json --second-session-file qa-b.json \
  --object-path /api/orders/1001 --object-path /api/orders/1002 \
  -o verificacion-bola
```

Los objetos deben pertenecer al entorno de prueba y estar aprobados para ambas
comparaciones. Solo se realizan GET; un `2xx` del segundo usuario se clasifica
como posible acceso cruzado para revision manual, no como vulnerabilidad
confirmada. No se prueban logout, compra, borrado ni cambio de contraseña.

Para compartir un solo paquete tras una evaluacion, combina el inventario de
superficie con un informe DAST y exporta HTML, JSON, CSV de IP y PDF:

```sh
python3 -m srfc export superficie/report.json --dast dast/report.json \
  --verify verificacion/report.json --brand web/report.json -o informe-compartible
```

La exportacion exige que ambos informes sean del mismo sitio. El PDF usa Chrome
o Chromium local, mantiene todas las secciones visibles y no se publica ni se
sube automaticamente. `--brand` puede incorporar el logo/favicon raster (PNG,
JPEG, WebP, GIF o ICO) descubierto en una ejecucion web; nunca incrusta SVG.
Usa `--no-pdf` si solo necesitas los formatos portables.

## Que obtiene y que no

- Nombres concretos en certificados publicos y direcciones DNS actuales.
- Procedencia de cada nombre y errores de descubrimiento.
- Estado TCP por direccion/puerto: abierto, cerrado, sin respuesta o error.
- HEAD HTTP(S), cabeceras (sin Set-Cookie), TLS y certificado verificado.
- Banners espontaneos de otros puertos, sin enviar pruebas de explotacion.
- Productos/versiones declarados en Server, X-Powered-By y saludos SSH,
  separados de la evidencia original y marcados como no verificados.
- Candidatos descubiertos pero no inspeccionados por el limite de hosts:
  no se pierden del JSON ni del HTML.
- Inventario deduplicado de IP, dominios relacionados, IPv4/IPv6 y procedencia.
- DNS A, AAAA, CNAME, MX, NS, TXT, CAA y SOA de los dominios iniciales.
- DNS A/AAAA/CNAME de hasta 100 hosts inspeccionados; IPv6 no depende de que
  la maquina local tenga conectividad IPv6.
- Resolucion inversa PTR, ASN, prefijo anunciado y nombre/rango de registro.
- Informe autocontenido estilo Linear/kube-commander con busqueda, filtros,
  inspector de activos y descarga del JSON/CSV sin servicios web ni dependencias.

**No garantiza descubrir todo.** No descubre automaticamente dominios raiz
relacionados, IP de origen detras de CDN, registros historicos, UDP ni servicios
autenticados. No determina el SO de forma fiable ni correlaciona CVE. Un banner
es una afirmacion remota, no una version confirmada.

No amplia IP a rangos, no sigue redirecciones y no conecta con direcciones privadas,
reservadas o no globales. Las conexiones usan la IP ya validada para evitar una
segunda resolucion del objetivo. Una IP compartida/CDN no demuestra propiedad:
comprueba la atribucion antes de elegir puertos o incluir subdominios.
Los rangos registrados/anunciados son contexto, no objetivos de escaneo.
El pais de RDAP es un dato de registro, no una geolocalizacion verificada.
Las respuestas de DNS publico y del resolvedor local se conservan por separado;
el inventario IP combina ambas. No se escanean automaticamente las IP adicionales
observadas mediante DNS publico ni las dependencias externas MX/NS/CNAME.

HTTP se interpreta en 80/8000/8080/8888; HTTPS en los puertos de `--tls-ports`
(443/8443 por defecto, sin agregarlos a `--ports`). En los demas se intenta leer
un banner. HEAD no descarga cuerpos ni ejecuta JavaScript. Un certificado no
confiable/caducado produce un error explicito; no se desactiva la validacion TLS.

El limite por defecto es 100 hosts y 8 trabajadores. `--timeout` limita operaciones
de socket individuales, no la duracion total ni el resolvedor DNS del sistema.
El informe avisa si se alcanza un limite o falla una fuente. Los puertos
sin respuesta no se consideran cerrados. Los certificados wildcard no se
convierten en hosts concretos.
El enriquecimiento se limita a 100 IP unicas y 8 trabajadores; las restantes
siguen en el inventario con estado `deferred`. Los fallos de fuentes se muestran
como advertencias, no como ausencia de infraestructura.

La CLI muestra las fases en stderr. Cada host distingue comprobaciones activas
desactivadas, no autorizadas para subdominios, sin IP publica o completadas.
Un resultado sin puertos comprobados no significa que no haya puertos abiertos.

Los informes pueden contener inventario sensible: guardalos y compartelos con
cuidado. Cada archivo se escribe atomicamente con permisos restrictivos; una
ejecucion posterior en la misma carpeta reemplaza los informes anteriores.

Salida: `0` sin advertencias, `2` con resultados parciales/advertencias o argumentos
invalidos, `1` por error de escritura/operacion, `130` por interrupcion.

## Desarrollo

Las pruebas son offline; no escanean objetivos reales. Si Nmap esta instalado,
su prueba de integracion identifica un servidor HTTP efimero en loopback:

```sh
python3 -m unittest discover -s tests -v
```
