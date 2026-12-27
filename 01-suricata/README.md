# Proyecto 1: detección de intrusiones con Suricata

Sensor IDS en un portátil reutilizado, con reglas propias probadas contra ataques lanzados desde otro equipo.

> Pruebas hechas solo sobre equipos propios, en mi red local.

<!-- PENDIENTE marca lo que falta. Borra estos comentarios antes de publicar. -->

## Problema

<!-- PENDIENTE, con tus palabras, 2 frases: ¿qué no verías en tu red sin un IDS? -->

## Arquitectura

```mermaid
flowchart LR
  A["Atacante<br/>Kali Linux<br/>nmap, hydra"] -->|Wi-Fi / LAN| S["Sensor<br/>ThinkPad, Ubuntu 26.04.1<br/>Suricata 8.0.9"]
  S --> E["eve.json"]
```

| Equipo | Papel | IP |
|---|---|---|
| ThinkPad, 4 hilos, 18 GB de RAM | Sensor y objetivo | 192.168.1.224 |
| Kali Linux | Atacante | 192.168.1.220 |

El sensor solo ve el tráfico que entra y sale de él, no el del resto de la red.

Reservé la IP del sensor en el DHCP del router, asociada a la MAC de la ThinkPad. `HOME_NET` apunta a esa dirección: si cambiara, las reglas dejarían de vigilar al equipo correcto.

## Paso a paso

### 1. Instalar Suricata

```bash
sudo apt-get install -y software-properties-common openssh-server jq tcpdump
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt-get update && sudo apt-get install -y suricata
```

Uso el PPA de OISF porque trae la 8.0.9; el repositorio de Ubuntu 26.04 se queda en la 8.0.3.

![Versiones de Ubuntu y Suricata](img/01-version.png)

### 2. Configurar el sensor

Cambios en `/etc/suricata/suricata.yaml`:

| Clave | Valor | Motivo |
|---|---|---|
| `HOME_NET` | `[192.168.1.224/32]` | <!-- PENDIENTE --> |
| `EXTERNAL_NET` | `any` | <!-- PENDIENTE: ¿qué pasaría con el atacante si dejas !$HOME_NET? --> |
| `af-packet: interface` | `wlp4s0` | <!-- PENDIENTE --> |
| `community-id` | `true` | <!-- PENDIENTE --> |
| `rule-files` | añade `/etc/suricata/rules/local.rules` | <!-- PENDIENTE --> |

![Configuración aplicada](img/02-configuracion.png)

```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
systemctl is-active suricata
```

![Servicio activo](img/04-servicio-activo.png)

### 3. Primera alerta

`curl -s http://1.1.1.1/` desde el sensor:

```json
{"timestamp":"2026-12-27T17:36:07.901401+0100","src_ip":"192.168.1.224","dest_port":80,"sid":2034567,"msg":"ET HUNTING curl User-Agent to Dotted Quad"}
```

![Primera alerta](img/05-primera-alerta.png)

### 4. Regla 1: escaneo de puertos

MITRE ATT&CK [T1046](https://attack.mitre.org/techniques/T1046/).

```
alert tcp any any -> $HOME_NET any (msg:"LAB Escaneo de puertos TCP"; flow:stateless; flags:S,CE; threshold:type both, track by_src, count 30, seconds 10; classtype:attempted-recon; metadata:mitre_technique_id T1046; sid:1000001; rev:1;)
```

<!-- PENDIENTE: explica flags:S,CE, type both y por qué 30 en 10 s. -->

Ataque (el filtro solo oculta la MAC): `sudo nmap -sS -Pn 192.168.1.224 | grep -v 'MAC Address'`

![Escaneo desde el atacante](img/06a-nmap.png)

```json
{"timestamp":"2026-12-27T17:37:24.158535+0100","src_ip":"192.168.1.220","dest_port":1098,"sid":1000001,"msg":"LAB Escaneo de puertos TCP"}
```

![Alerta de escaneo](img/06b-alerta-escaneo.png)

El mismo escaneo disparó cinco reglas públicas de ET SCAN (MySQL, Oracle, PostgreSQL, VNC y MSSQL).

Las reglas públicas que saltaron vigilan puertos concretos. La mía cuenta intentos de conexión a cualquier puerto, así que detecta el escaneo aunque no toque esos servicios.

### 5. Regla 2: fuerza bruta SSH

MITRE ATT&CK [T1110.001](https://attack.mitre.org/techniques/T1110/001/).

```
alert ssh any any -> $HOME_NET any (msg:"LAB Posible fuerza bruta SSH"; flow:to_server,established; ssh.software; content:"ssh"; nocase; threshold:type both, track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1000002; rev:1;)
```

SSH va cifrado y Suricata no puede ver si una contraseña falla, así que cuento conexiones. A cambio, varias conexiones legítimas seguidas también pueden dispararla. Los fallos reales los confirmo en los registros del equipo.

<!-- PENDIENTE: por qué 5 conexiones en 60 s. -->

Ataque, con un usuario que no existe:

```bash
seq -f 'clave%g' 1 12 > pw.txt
hydra -l usuariolab -P pw.txt -t 4 ssh://192.168.1.224
```

![Hydra](img/07a-hydra.png)

```json
{"timestamp":"2026-12-27T17:25:24.642365+0100","src_ip":"192.168.1.220","dest_port":22,"sid":2001219,"msg":"ET SCAN Potential SSH Scan"}
{"timestamp":"2026-12-27T17:25:24.678975+0100","src_ip":"192.168.1.220","dest_port":22,"sid":1000002,"msg":"LAB Posible fuerza bruta SSH"}
{"timestamp":"2026-12-27T17:25:24.678975+0100","src_ip":"192.168.1.220","dest_port":22,"sid":2006546,"msg":"ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack"}
```

![Alerta de fuerza bruta](img/07b-alerta-ssh.png)

Mi regla saltó junto a dos públicas de ET SCAN.

<!-- PENDIENTE: la 2006546 busca clientes que usan LibSSH. ¿Qué pasa si el atacante usa otro cliente? ¿Y con tu regla? -->

### 6. Regla 3: scripts HTTP de Nmap

<!-- PENDIENTE: igual que la anterior.
![Nmap NSE](img/08a-nse.png)
![Alerta de NSE](img/08b-alerta-nse.png)
-->

## Falso positivo

<!-- PENDIENTE: qué lo causó, qué ajuste elegiste y qué dejas de ver.
![Falso positivo](img/09a-falso-positivo.png)
![Después del ajuste](img/09b-ajustado.png)
-->

## Resultados

| Prueba | SID esperado | Resultado |
|---|---|---|
| `nmap -sS` | 1000001 | Detectado el 27/12/2026 |
| `hydra` por SSH | 1000002 | Detectado el 27/12/2026 |
| `nmap --script http-*` | 1000003 | <!-- PENDIENTE --> |
| Uso normal | ninguno | <!-- PENDIENTE --> |

<!-- PENDIENTE: ![Pruebas repetibles](img/10-pruebas.png) -->

## Qué falló

| Síntoma | Causa | Solución |
|---|---|---|
| `systemctl is-active suricata` daba `failed` tras instalar | El servicio arrancó con la interfaz por defecto, `eth0`, que no existe en este equipo: `eth0: failed to find interface: No such device` | Poner `wlp4s0` en `af-packet` y reiniciar |
| `E: La orden de actualización no necesita argumentos` | Escribí `$$` en vez de `&&`: Bash lo sustituye por su PID y se lo pasa a `apt-get update` | Usar `&&` |
| Kali marcaba las 11:25:13 al lanzar Hydra y Suricata alertó a las 17:25:24 | <!-- PENDIENTE: ¿qué son las 6 horas y qué son los 11 segundos? Pista: compara `timedatectl` en los dos equipos y lee el aviso de Hydra en la captura 07a --> | <!-- PENDIENTE: qué cambiaste y por qué importa al cruzar registros de varios equipos --> |

![Error del primer arranque](img/03-fallo-servicio.png)

## Cómo se aplicaría en una empresa

En este laboratorio Suricata está instalado en el mismo equipo que vigila, así que solo ve su tráfico, y funciona como IDS: avisa, pero no bloquea. En una empresa vigilaría la red entera, con uno de estos dos montajes:

| Montaje | Cómo recibe el tráfico | Ventaja | Inconveniente |
|---|---|---|---|
| Con una copia (*port mirroring*) | El switch le envía una copia | Si falla, la red sigue funcionando | No bloquea por sí mismo |
| En medio (*inline*, IPS) | Todo el tráfico lo atraviesa | Puede bloquear ataques | Si falla, puede cortar la conexión; un falso positivo bloquea a usuarios legítimos |

`HOME_NET` pasaría a ser el rango de la empresa, y las alertas irían a un SIEM, donde un analista las cruza con los registros de los equipos y decide si son un ataque o un falso positivo.

## Límites y siguientes pasos

<!-- PENDIENTE: un escaneo lento no llega al umbral, y el sensor no ve el resto de la red. Siguiente: enviar eve.json a Wazuh. -->

## Cómo lo defendería en una entrevista

<!-- PENDIENTE: tres preguntas técnicas y tu respuesta. -->
