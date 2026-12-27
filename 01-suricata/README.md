# Proyecto 1: detección de intrusiones con Suricata

Convertí un portátil viejo en un sensor de intrusiones con Suricata, preparé tres reglas y las probé atacándolo desde Kali Linux. Aquí está el proceso completo, con los errores incluidos, para que puedas repetirlo en tu red.

> **Usa estos comandos solo contra equipos tuyos** o con autorización por escrito. Todas las pruebas de este proyecto se hicieron sobre equipos propios, en mi red local.

**Resultado:** las tres reglas detectaron su ataque, y documento un falso positivo real y cómo distinguirlo.

![Kali ataca por la red local los servicios de la ThinkPad. Suricata inspecciona una copia del tráfico y escribe alertas en eve.json, que comparo con los registros de SSH de journalctl](img/arquitectura.png)

## Reglas de un vistazo

| SID | Qué detecta | MITRE ATT&CK | Límite conocido |
|---|---|---|---|
| [1000001](#4-regla-1-escaneo-de-puertos) | Escaneo de puertos: 30 intentos de conexión en 10 segundos | T1046 | No ve los escaneos lentos |
| [1000002](#5-regla-2-fuerza-bruta-ssh) | Fuerza bruta SSH: 5 conexiones en 60 segundos | T1110.001 | Salta con tareas automáticas legítimas; no ve clientes como Paramiko o PuTTY |
| [1000003](#6-regla-3-scripts-http-de-nmap) | Scripts HTTP de Nmap, por su User-Agent | T1595.002 | Se esquiva cambiando el User-Agent |

El archivo completo está en [`reglas/local.rules`](reglas/local.rules).

## Problema

Sin un IDS, un escaneo de puertos o un ataque de fuerza bruta contra un equipo de mi red puede pasar sin que me entere. Con este sensor quiero que esos intentos generen una alerta y aprender a distinguir un ataque del uso normal.

## Arquitectura

| Equipo | Papel | IP |
|---|---|---|
| ThinkPad, 4 hilos, 18 GB de RAM | Sensor y objetivo | 192.168.1.224 |
| Kali Linux | Atacante | 192.168.1.220 |

El sensor solo ve el tráfico que entra y sale de él, no el del resto de la red.

Reservé la IP del sensor en el DHCP del router, asociada a la MAC de la ThinkPad. `HOME_NET` apunta a esa dirección: si cambiara, las reglas dejarían de vigilar al equipo correcto.

## Qué necesitas

- **Un equipo que hará de sensor,** con Ubuntu. Yo usé la versión 26.04.
- **Un segundo equipo para atacar,** en la misma red, con Nmap y Hydra. Kali los trae instalados.
- **Permisos de administrador** en los dos.

Cambia estos valores por los tuyos en todos los comandos:

| Valor de esta guía | Qué es | Cómo encontrar el tuyo |
|---|---|---|
| `192.168.1.224` | IP del sensor | `ip -4 -br a`, en el sensor |
| `wlp4s0` | Interfaz de red del sensor | La primera columna del mismo comando |
| `192.168.1.220` | IP del atacante | `ip -4 -br a`, en el atacante |
| `alvaro` | Usuario del sensor | `whoami`, en el sensor |

Antes de empezar, reserva la IP del sensor en tu router y comprueba con `timedatectl` que los dos equipos tienen la misma zona horaria.

## Paso a paso

### 1. Instalar Suricata

```bash
sudo apt-get install -y software-properties-common openssh-server jq tcpdump
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt-get update && sudo apt-get install -y suricata
```

`openssh-server` solo hace falta para las pruebas de SSH. `jq` sirve para leer las alertas.

Uso el PPA de OISF porque trae la 8.0.9; el repositorio de Ubuntu 26.04 se queda en la 8.0.3.

![Versiones de Ubuntu y Suricata](img/01-version.png)

### 2. Configurar el sensor

Guarda una copia y abre la configuración:

```bash
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.orig
sudo nano /etc/suricata/suricata.yaml
```

Busca estas claves y cámbialas. `interface: eth0` aparece en varias secciones: modifica solo la que está bajo `af-packet:`.

| Clave | Valor | Motivo |
|---|---|---|
| `HOME_NET` | `"[192.168.1.224/32]"` | Es el único equipo que protejo. Mis reglas solo miran el tráfico que va hacia él |
| `EXTERNAL_NET` | `"any"` | Con los valores por defecto, `HOME_NET` incluye todas las redes privadas y `EXTERNAL_NET` es el resto: Kali, en mi misma red, contaría como interno y las reglas que buscan atacantes externos no saltarían. Con `any`, el origen no importa |
| `af-packet: interface` | `wlp4s0` | Es la interfaz Wi-Fi de la ThinkPad. Por defecto viene `eth0`, que aquí no existe |
| `community-id` | `true` | Da a cada conexión un identificador que otras herramientas calculan igual, y así puedo cruzar sus registros |
| `rule-files` | añade `/etc/suricata/rules/local.rules` | Guardo mis reglas aparte, porque `suricata-update` regenera el archivo de las públicas |

El final de `rule-files` queda así:

```yaml
rule-files:
  - suricata.rules
  - /etc/suricata/rules/local.rules
```

![Configuración aplicada](img/02-configuracion.png)

Copia las reglas de este proyecto desde la carpeta `01-suricata`, descarga las públicas, comprueba la configuración y reinicia:

```bash
sudo install -D -m 644 reglas/local.rules /etc/suricata/rules/local.rules
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
systemctl is-active suricata
```

Tiene que responder `active`. Si no, mira el motivo con `sudo journalctl -u suricata -n 30`.

![Servicio activo](img/04-servicio-activo.png)

### 3. Primera alerta

En una terminal del sensor, deja abiertas las alertas en directo. La usarás en todas las pruebas:

```bash
sudo tail -n0 -F /var/log/suricata/eve.json | jq -c 'select(.event_type=="alert") | {timestamp, src_ip, dest_port, sid: .alert.signature_id, msg: .alert.signature}'
```

En otra terminal del sensor, lanza `curl -s http://1.1.1.1/`. Es una prueba inofensiva que dispara una regla pública:

```json
{"timestamp":"2026-12-27T17:36:07.901401+0100","src_ip":"192.168.1.224","dest_port":80,"sid":2034567,"msg":"ET HUNTING curl User-Agent to Dotted Quad"}
```

![Primera alerta](img/05-primera-alerta.png)

### 4. Regla 1: escaneo de puertos

MITRE ATT&CK [T1046](https://attack.mitre.org/techniques/T1046/).

```
alert tcp any any -> $HOME_NET any (msg:"LAB Escaneo de puertos TCP"; flow:stateless; flags:S,CE; threshold:type both, track by_src, count 30, seconds 10; classtype:attempted-recon; metadata:mitre_technique_id T1046; sid:1000001; rev:1;)
```

- **`flags:S,CE`:** busco paquetes que solo llevan SYN, el primer paso de una conexión TCP. `CE` ignora los dos bits de control de congestión, que pueden venir activados.
- **`threshold:type both`:** la alerta salta al llegar a 30 intentos y solo una vez por ventana. Sin esto, un escaneo de 1000 puertos generaría cientos de alertas.
- **30 en 10 segundos:** Nmap probó 1000 puertos en unos 2 segundos, así que supera el umbral de sobra. Un equipo normal rara vez abre 30 conexiones nuevas contra el mismo sensor en ese tiempo.

Ataque, desde Kali. El filtro solo oculta la MAC:

```bash
sudo nmap -sS -Pn 192.168.1.224 | grep -v 'MAC Address'
```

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

El motivo del umbral está en [Falso positivo](#falso-positivo).

Ataque, desde Kali, con un usuario que no existe:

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

Si repites el ataque enseguida, puede que no salte: las versiones recientes de OpenSSH bloquean un rato al equipo que falla mucho. Espera unos minutos.

Mi regla saltó junto a dos públicas de ET SCAN.

La pública 2006546 solo reconoce clientes que usan la librería LibSSH, como Hydra. La mía busca «ssh» en el nombre del cliente, así que cubre más, aunque no todos (ver [Límites](#límites-y-siguientes-pasos)).

### 6. Regla 3: scripts HTTP de Nmap

MITRE ATT&CK [T1595.002](https://attack.mitre.org/techniques/T1595/002/).

```
alert http any any -> $HOME_NET any (msg:"LAB Nmap NSE por User-Agent"; flow:to_server,established; http.user_agent; content:"Nmap Scripting Engine"; nocase; threshold:type limit, track by_src, count 1, seconds 60; classtype:web-application-attack; sid:1000003; rev:1;)
```

Aquí basta una petición porque Nmap se presenta con su nombre, y eso ya lo delata. Una conexión SSH, en cambio, es normal: solo sospecho cuando hay muchas seguidas. La regla 3 busca una firma; la 2, un comportamiento.

Servidor web de prueba, en el sensor:

```bash
mkdir -p ~/web && cd ~/web && echo hola > index.html && python3 -m http.server 8080
```

Páralo con Ctrl+C al terminar: cualquiera en tu red puede abrirlo.

Ataque, desde Kali:

```bash
sudo nmap -p 8080 --script http-title,http-headers 192.168.1.224
```

![Nmap NSE](img/08a-nse.png)

Alertas del primer intento, a las 18:08. La captura de Nmap es de la repetición de las 18:10, con el comando ya corregido:

```json
{"timestamp":"2026-12-27T18:08:54.495435+0100","src_ip":"192.168.1.220","dest_port":8080,"sid":1000003,"msg":"LAB Nmap NSE por User-Agent"}
{"timestamp":"2026-12-27T18:08:54.495435+0100","src_ip":"192.168.1.220","dest_port":8080,"sid":2009358,"msg":"ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine)"}
{"timestamp":"2026-12-27T18:08:54.501949+0100","src_ip":"192.168.1.224","dest_port":37656,"sid":2034636,"msg":"ET INFO Python SimpleHTTP ServerBanner"}
```

![Alerta de NSE](img/08b-alerta-nse.png)

La pública 2009358 detecta lo mismo que la mía. La 2034636 salta por la respuesta del sensor: su cabecera delata que el servidor es el de Python.

El atacante puede cambiar ese nombre y esquivar la regla. Si además escanea muchos puertos, lo detectaría la regla 1, que cuenta intentos de conexión y no depende de cómo se presente. Si solo prueba un puerto, no saltaría ninguna de las dos.

## Falso positivo

Seis accesos SSH legítimos seguidos, con clave y desde Kali, dispararon la regla 2. Las dos primeras líneas crean la clave y la autorizan en el sensor; si ya tienes una, sáltate la primera:

```bash
ssh-keygen -t ed25519
ssh-copy-id alvaro@192.168.1.224
for i in 1 2 3 4 5 6; do ssh alvaro@192.168.1.224 true; done
```

```json
{"timestamp":"2026-12-27T18:12:27.597194+0100","src_ip":"192.168.1.220","dest_port":22,"sid":2001219,"msg":"ET SCAN Potential SSH Scan"}
{"timestamp":"2026-12-27T18:12:27.614844+0100","src_ip":"192.168.1.220","dest_port":22,"sid":1000002,"msg":"LAB Posible fuerza bruta SSH"}
```

![Falso positivo](img/09a-falso-positivo.png)

Una persona rara vez abre cinco conexiones SSH en un minuto, así que el umbral es razonable para uso manual. El falso positivo aparece con tareas automáticas, como copias de seguridad o Ansible. En una empresa excluiría solo esos equipos conocidos y comprobaría el resto en los registros.

Por eso dejo la regla igual, sin subir el umbral.

Los registros de SSH aclaran lo que Suricata no puede ver:

```bash
sudo journalctl -u ssh --since today --no-pager | grep -E 'Invalid user usuariolab|Accepted'
```

![Ataque y acceso legítimo en los registros](img/09b-registros-ssh.png)

A las 17:25 hay cinco conexiones con un usuario que no existe: es el ataque. A las 18:12 hay seis accesos aceptados con clave: es el falso positivo. Para Suricata, los dos casos son conexiones SSH seguidas desde la misma IP.

## Resultados

| Prueba | SID esperado | MITRE ATT&CK | Resultado |
|---|---|---|---|
| `nmap -sS` | 1000001 | [T1046](https://attack.mitre.org/techniques/T1046/) | Detectado el 27/12/2026 |
| `hydra` por SSH | 1000002 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Detectado el 27/12/2026 |
| `nmap --script http-*` | 1000003 | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Detectado el 27/12/2026 |

No he hecho una prueba larga de uso normal, así que no sé cuántos falsos positivos darían las reglas en el día a día.

## Qué falló

| Síntoma | Causa | Solución |
|---|---|---|
| `systemctl is-active suricata` daba `failed` tras instalar | El servicio arrancó con la interfaz por defecto, `eth0`, que no existe en este equipo: `eth0: failed to find interface: No such device` | Poner `wlp4s0` en `af-packet` y reiniciar |
| `E: La orden de actualización no necesita argumentos` | Escribí `$$` en vez de `&&`: Bash lo sustituye por su PID y se lo pasa a `apt-get update` | Usar `&&` |
| Kali marcaba las 11:25:13 al lanzar Hydra y Suricata alertó a las 17:25:24 | Kali tenía otra zona horaria, 6 horas por detrás. Los 11 segundos restantes incluyen los 10 que esperó Hydra al encontrar una sesión anterior | Poner Kali en `Europe/Madrid` con `timedatectl`. Si los relojes no coinciden, no puedo ordenar los hechos al cruzar registros de varios equipos |
| Nmap: `Failed to resolve "http-headers"` | Puse un espacio tras la coma en `--script http-title, http-headers`: Nmap tomó `http-headers` por un equipo que escanear | Escribir la lista sin espacios |

![Error del primer arranque](img/03-fallo-servicio.png)

## Cómo se aplicaría en una empresa

En este laboratorio Suricata está instalado en el mismo equipo que vigila, así que solo ve su tráfico, y funciona como IDS: avisa, pero no bloquea. En una empresa vigilaría la red entera, con uno de estos dos montajes:

| Montaje | Cómo recibe el tráfico | Ventaja | Inconveniente |
|---|---|---|---|
| Con una copia (*port mirroring*) | El switch le envía una copia | Si falla, la red sigue funcionando | No bloquea por sí mismo |
| En medio (*inline*, IPS) | Todo el tráfico lo atraviesa | Puede bloquear ataques | Si falla, puede cortar la conexión; un falso positivo bloquea a usuarios legítimos |

`HOME_NET` pasaría a ser el rango de la empresa, y las alertas irían a un SIEM, donde un analista las cruza con los registros de los equipos y decide si son un ataque o un falso positivo.

## Límites y siguientes pasos

- **Escaneos lentos:** quien pruebe menos de 30 puertos cada 10 segundos no dispara la regla 1. Bajar el umbral detectaría más, pero también daría más falsos positivos.
- **Visibilidad:** el sensor solo ve el tráfico de su propio equipo.
- **Clientes SSH sin «ssh» en el nombre:** Paramiko y PuTTY se le escapan a la regla 2. Un posible siguiente paso es mirar la versión del protocolo (`ssh.proto`) en vez del nombre.
- **Tráfico cifrado:** Suricata ve que hay una conexión SSH, pero no si la contraseña era correcta.

El siguiente paso es enviar `eve.json` a Wazuh y cruzar ahí las alertas con los registros de SSH, que en este proyecto he comparado a mano.

## Si quieres dejarlo funcionando en tu equipo

- **Arranque automático:** `sudo systemctl enable suricata`.
- **Reglas públicas al día:** repite `sudo suricata-update && sudo systemctl restart suricata` cada cierto tiempo.
- **Una alerta no es un ataque confirmado:** compárala con los registros del equipo, como en [Falso positivo](#falso-positivo).
- **Suricata avisa, no bloquea.** Mantén el sistema actualizado y usa claves en vez de contraseñas para SSH.
- **Si instalaste SSH solo para las pruebas,** quítalo con `sudo apt-get remove openssh-server`.

Documentación oficial: [Suricata](https://docs.suricata.io/en/latest/) y [umbrales de las reglas](https://docs.suricata.io/en/latest/rules/thresholding.html).
