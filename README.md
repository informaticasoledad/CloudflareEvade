# Guía de uso: CloudflareEvade (v1.2) para Technitium DNS

**CloudflareEvade** es una DNS App nativa en C# (`IDnsPostProcessor`) para **Technitium DNS Server** que intercepta al vuelo las respuestas DNS de dominios alojados en Cloudflare y sustituye automáticamente las direcciones IPv4 (`A`) e IPv6 (`AAAA`) bloqueadas por operadoras españolas por IPs vecinas limpias dentro de los rangos *anycast* oficiales de Cloudflare.

---

## 1. Qué hace el paquete

* **Actualización automática en segundo plano:** Consulta la lista de IPs bloqueadas cada 30 segundos (por defecto) y los rangos oficiales de Cloudflare (`ips-v4` e `ips-v6`) cada 24 horas. Si una descarga falla durante un bloqueo, mantiene en memoria la última lista válida.
* **Reescritura IPv4 e IPv6 al vuelo:**
  * **IPv4 (`A`):** Busca una IP vecina libre dentro del mismo prefijo CIDR de Cloudflare.
  * **IPv6 (`AAAA`):** Busca una IP vecina libre dentro del mismo `/64` (y si todo el `/64` está bloqueado, salta a un `/64` adyacente dentro del mismo `/48`).
* **Limpieza de DNSSEC y `HTTPS`:** Cuando reescribe una IP, elimina el flag `AD` y los registros `RRSIG` afectados (evitando errores `SERVFAIL`) y retira los registros `HTTPS` cuyo `ipv4hint` o `ipv6hint` contenga una IP bloqueada para forzar al navegador a usar la IP limpia.
* **Control de TTL inteligente:** Permite limitar el TTL de Cloudflare a 30 segundos únicamente cuando existan bloqueos activos (`capTtlOnlyWhenBlocked: true`) o de forma continua (`false`).
* **Redirecciones manuales y bloqueo estático:** Soporta redirecciones fijas por dominio (`redirects`) y listas manuales de IPs/rangos bloqueados (`staticBlockedIps`), editables desde la web o por API HTTP.

---

## 2. Compilación y empaquetado (Unraid / Docker)

No necesitas instalar el SDK de .NET en tu servidor. Con los tres archivos fuente (`CloudflareEvadeApp.csproj`, `dnsApp.config` y `App.cs`) guardados en una carpeta (por ejemplo, `/mnt/user/appdata/cf-evade-src`), ejecuta lo siguiente en la terminal:

```bash
cd /mnt/user/appdata/cf-evade-src
CONTAINER="TechnitiumDNS" # Sustituye por el nombre exacto de tu contenedor

# 1. Extraer las librerías exactas de tu instancia de Technitium (solo necesario la primera vez o tras actualizar Technitium)
mkdir -p refs
docker cp "$CONTAINER":/opt/technitium/dns/DnsServerCore.ApplicationCommon.dll refs/
docker cp "$CONTAINER":/opt/technitium/dns/TechnitiumLibrary.dll refs/
docker cp "$CONTAINER":/opt/technitium/dns/TechnitiumLibrary.Net.dll refs/

# 2. Detectar la versión de .NET del contenedor y ajustar el .csproj
NET_VER=$(docker exec "$CONTAINER" dotnet --list-runtimes | grep -oE 'Microsoft\.NETCore\.App [0-9]+' | head -n1 | awk '{print $2}')
sed -i "s|<TargetFramework>net[0-9]*\.0</TargetFramework>|<TargetFramework>net${NET_VER}.0</TargetFramework>|" CloudflareEvadeApp.csproj

# 3. Compilar en un contenedor temporal del SDK de .NET
rm -rf bin obj out CloudflareEvadeApp.zip
docker run --rm -v "$(pwd)":/src -w /src "mcr.microsoft.com/dotnet/sdk:${NET_VER}.0" \
  dotnet build -c Release -o /src/out

# 4. Empaquetar el ZIP (es obligatorio incluir .dll, .deps.json y dnsApp.config en la raíz)
zip -j CloudflareEvadeApp.zip out/CloudflareEvadeApp.dll out/CloudflareEvadeApp.deps.json out/dnsApp.config
unzip -l CloudflareEvadeApp.zip
```

> **Importante:** Al ejecutar `unzip -l CloudflareEvadeApp.zip`, deben aparecer exactamente los **3 archivos en la raíz sin subcarpetas**: `CloudflareEvadeApp.dll`, `CloudflareEvadeApp.deps.json` y `dnsApp.config`. Si falta `.deps.json`, Technitium mostrará la App como `Version 0.0` y no cargará el procesador.

---

## 3. Instalación y ajustes previos en Technitium

1. **Instalar el paquete:**
   * Ve a **Apps** → **Install**.
   * Nombre de la App: `CloudflareEvade`.
   * Selecciona `CloudflareEvadeApp.zip` y pulsa **Install**.
   * *Nota al actualizar:* Si actualizas desde una versión anterior con **Update**, Technitium conserva tu `dnsApp.config` previo. Si quieres cargar el JSON nuevo con todos los parámetros de la v1.2, pulsa **Uninstall** primero y vuelve a instalarlo en limpio.
2. **Comprobar que cargó correctamente:**
   * En la pestaña **Apps**, debe aparecer **Version 1.2** junto a la clase **`CloudflareEvade.App`** y la etiqueta **`PostProcessor`**.
3. **Ajustar la caché de Technitium:**
   * Ve a **Settings** → **Cache** y asegúrate de que **Minimum Record TTL** sea de **`30` segundos o inferior** (por defecto es `10`).

---

## 4. Configuración (`dnsApp.config`)

Puedes editar estos parámetros en cualquier momento desde **Apps** → **CloudflareEvade** → **Config** y pulsar **Save** (se aplican al instante sin reiniciar el servidor DNS).

```json
{
  "enableEvade": true,
  "enableIpv6Evade": true,
  "capTtlOnlyWhenBlocked": true,
  "blocklistUrl": "https://hayahora.futbol/estado/blocked-digi.txt",
  "blocklistIpv6Url": "",
  "staticBlockedIps": [
  ],
  "cloudflareIpv4Url": "https://www.cloudflare.com/ips-v4",
  "cloudflareIpv6Url": "https://www.cloudflare.com/ips-v6",
  "refreshIntervalSeconds": 30,
  "rewriteTtl": 30,
  "stripHttpsOnBlock": true,
  "redirects": {
  }
}
```

### Referencia de parámetros

| Parámetro | Tipo | Descripción |
|---|---|---|
| `enableEvade` | `bool` | Activa (`true`) o desactiva (`false`) el procesado completo de la App. |
| `enableIpv6Evade` | `bool` | Activa o desactiva la reescritura de registros `AAAA` y `ipv6hint`. |
| `capTtlOnlyWhenBlocked` | `bool` | En `true`, solo recorta el TTL a `rewriteTtl` cuando hay al menos 1 IP bloqueada activa. En `false`, recorta el TTL de Cloudflare siempre. |
| `blocklistUrl` | `string` | URL principal de IPs bloqueadas (admite IPv4, IPv6 y CIDR IPv6). Ejemplos de `hayahora.futbol`: `blocked-digi.txt`, `blocked-movistar.txt`, `blocked-vodafone.txt`, `blocked-orange.txt`, `blocked-masmovil.txt` o `blocked-any.txt`. |
| `blocklistIpv6Url` | `string` | URL secundaria opcional para listas dedicadas de IPv6 (por ejemplo, una sonda propia o lista comunitaria). |
| `staticBlockedIps` | `array` | Lista manual de IPs IPv4, IPv6 o rangos IPv6 (`/64`) que siempre se considerarán bloqueados. Muy útil para pruebas o bloqueos no listados aún. |
| `cloudflareIpv4Url` / `Ipv6Url` | `string` | URLs oficiales de Cloudflare para actualizar sus rangos *anycast* cada 24 horas. |
| `refreshIntervalSeconds` | `int` | Frecuencia en segundos con la que se consulta `blocklistUrl` (mínimo `10`). |
| `rewriteTtl` | `int` | TTL máximo (en segundos) aplicado a las respuestas reescritas o limitadas. |
| `stripHttpsOnBlock` | `bool` | Si es `true`, elimina registros `HTTPS` cuando sus *hints* incluyen una IP bloqueada. |
| `redirects` | `object` | Redirecciones manuales por dominio (útil para webs fuera de Cloudflare). Admite una sola IP o un array con IPv4 e IPv6: `"ejemplo.com": ["1.2.3.4", "2606:4700::1"]`. |

---

## 5. Control y automatización por API HTTP

Si deseas actualizar `redirects`, `staticBlockedIps` o activar/desactivar la App desde un script externo sin entrar al panel web, utiliza el endpoint oficial de Technitium:

```bash
curl -X POST "http://<IP_TECHNITIUM>:5380/api/apps/config/set?token=<TU_API_TOKEN>&name=CloudflareEvade" \
  --data-urlencode "config@dnsApp.config"
```

---

## 6. Cómo comprobar que funciona (sin esperar a un partido)

1. **Revisar los logs de arranque:**
   * Ve a **Logs** → **View Logs** y abre el archivo del día actual.
   * Debes ver `CloudflareEvade v1.2 inicializada (...)` y `CloudflareEvade: listas activas -> X IPv4, Y IPv6, Z rangos IPv6.`
2. **Probar la reescritura IPv4 o IPv6 con `staticBlockedIps`:**
   * Abre **DNS Client** en Technitium. En **Server**, escribe `127.0.0.1` o la IP local de Technitium *(no uses `This Server {this-server}`, ya que las consultas internas pueden saltarse los `PostProcessor`)*.
   * Resuelve `cloudflare.com` (tipo `A` o `AAAA`) y copia una de las IPs devueltas.
   * Entra en **Apps** → **CloudflareEvade** → **Config**, añade esa IP dentro de `"staticBlockedIps": [ "<IP_COPIADA>" ]` y pulsa **Save**.
   * Vuelve a resolver `cloudflare.com` en **DNS Client** contra `127.0.0.1`.
   * **Resultado esperado:** La IP bloqueada desaparece y es sustituida al vuelo por su IP vecina limpia con `TTL` de `30`. Al terminar la prueba, vacía `"staticBlockedIps": []` y guarda.

---

## 7. Consideraciones en redes con IPv6 (UniFi / Doble pila)

* **Technitium no necesita IPv6 para reescribir `AAAA`:** Puede recibir consultas por IPv4, resolver los registros `AAAA` y devolver la IPv6 limpia por IPv4. Si tu servidor no tiene salida a internet por IPv6, mantén desmarcada la opción **Prefer IPv6** en **Settings** → **General** de Technitium.
* **Evitar fugas DNS por IPv6 en el router:** Si tus clientes tienen IPv6 activo y tu router (por ejemplo, UniFi) anuncia los DNS IPv6 de tu operadora por *RA/RDNSS*, los dispositivos se saltarán Technitium. Para evitarlo:
  * **Opción recomendada:** Asigna una dirección IPv6 privada fija (**ULA**, ej. `fd10:20:30:10::53`) a Technitium en su VLAN y configúrala manualmente en **Settings** → **Networks** → *(tu red)* → **IPv6** → **Advanced (Manual)** → **DNS Server**.
  * **Alternativa sin IPv6 en Unraid:** Desactiva IPv6 en las VLANs de clientes (**IPv6 Interface Type: None**) para garantizar que el 100 % del tráfico DNS pase por la IPv4 de Technitium.
