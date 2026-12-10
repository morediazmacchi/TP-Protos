# TP Especial - Protocolos de Comunicación 2026/2 - Grupo 7

Servidor proxy SOCKSv5 (RFC 1928) con autenticación usuario/contraseña
(RFC 1929), más un protocolo propio de monitoreo y configuración con su
cliente.

## Materiales

- `src/`: código fuente del servidor, del cliente y los tests. También está
  acá el código provisto por la cátedra (buffer, selector, stm, parser,
  parser_utils, netutils, args).
- `doc/protocolo-management.md`: especificación del protocolo de monitoreo
  y configuración.
- `doc/informe.pdf`: informe del trabajo. Se agrega para la entrega final.
- `Makefile`: para compilar todo.
- `tests/stress/`: pruebas de stress (conexiones máximas, throughput y tiempo de
  establecimiento) que usamos para el informe.

## Compilación

Hace falta Linux, gcc (o cualquier compilador C11) y make. En macOS no compila
directamente porque el código usa `MSG_NOSIGNAL`, que es de Linux.

```
make
```

Para borrar lo compilado:

```
make clean
```

Los tests unitarios usan la librería check (`libcheck`, en Debian/Ubuntu
el paquete es `check`). Se corren con:

```
make test
```

## Artefactos

Después de `make` quedan:

- `bin/socks5d`: el servidor proxy.
- `bin/client`: el cliente de monitoreo y configuración.

Los objetos intermedios van a `obj/`.

## Ejecución

### Servidor

```
./bin/socks5d [-h] [-v] [-N] [-l <SOCKS addr>] [-p <SOCKS port>]
              [-L <conf addr>] [-P <conf port>] [-u <user>:<pass>]...
              [-a <user>:<pass>]...
```

| Opción | Descripción | Default |
| --- | --- | --- |
| `-h` | Imprime la ayuda y termina | |
| `-v` | Imprime la versión y termina | |
| `-l <addr>` | Dirección donde escucha el proxy SOCKS | `::` (IPv4 e IPv6) |
| `-p <port>` | Puerto del proxy SOCKS | `1080` |
| `-L <addr>` | Dirección del servicio de management | `127.0.0.1` |
| `-P <port>` | Puerto del servicio de management | `8080` |
| `-u <user>:<pass>` | Usuario habilitado para usar el proxy. Se puede repetir hasta 10 veces | |
| `-a <user>:<pass>` | Administrador del servicio de management. Se puede repetir hasta 10 veces | |
| `-N` | Deshabilita los disectores de credenciales | |

Ejemplo:

```
./bin/socks5d -u juan:1234 -u ana:abcd -a admin:secreto > access.log
```

Para cerrarlo, Ctrl+C (SIGINT) o SIGTERM: deja de aceptar conexiones nuevas y
termina cuando se cierran las que están activas. Una segunda señal lo corta en
el momento.

El registro de accesos sale por salida estándar, una línea por conexión,
separado por tabs:

```
fecha  usuario  A  ip_cliente  puerto_cliente  destino  puerto_destino  código_respuesta
fecha  usuario  F  ip_cliente  puerto_cliente
```

Las líneas con `A` son pedidos de conexión (el código es el REP de SOCKS,
`0x00` si salió bien). Las líneas con `F` son autenticaciones fallidas.
La fecha está en UTC.

Para probarlo con curl:

```
curl -x socks5h://juan:1234@localhost:1080 http://example.com
```

### Cliente de management

```
./bin/client [-h] [-v] [-L <conf addr>] [-P <conf port>] -u <user>:<pass> <comando> [args...]
```

`-L` y `-P` tienen los mismos defaults que en el servidor. Las credenciales
son las de un administrador (`-a` en el servidor). Los usuarios del proxy no
pueden administrarlo.

| Comando | Qué hace |
| --- | --- |
| `stats` | Muestra conexiones históricas, concurrentes, bytes transferidos y cantidad de usuarios |
| `users` | Lista los usuarios |
| `adduser <user> <pass>` | Agrega un usuario |
| `deluser <user>` | Borra un usuario |

Ejemplos:

```
./bin/client -u admin:secreto stats
./bin/client -u admin:secreto adduser pedro 4321
./bin/client -u admin:secreto deluser juan
```

Por ejemplo, `stats` muestra:

```
Conexiones históricas:   12
Conexiones concurrentes: 3
Bytes transferidos:      5000567 (4.77 MB)
Usuarios del proxy:      2
```

Devuelve 0 si la operación salió bien y 1 si no. Los errores se muestran por
salida de error, por ejemplo `Error: el usuario no existe`.

También se puede usar el protocolo a mano con `nc 127.0.0.1 8080`, ver
`doc/protocolo-management.md`.

## Pruebas de stress

Necesitan Python 3. Después de compilar con `make`, desde la raíz del repo:

```
./tests/stress/run.sh
```

Levanta un servidor de eco local (puertos 9000 y 9001) y el proxy en los
puertos 11080 y 18080, y mide:

- cuántas conexiones simultáneas acepta (abre 600 clientes),
- la descarga de 2 GB por una sola conexión,
- el tiempo de establecimiento con 1 y con 500 clientes a la vez,
- el throughput de eco con 1, 2, 5, 10, 25, 50, 100, 250 y 500 conexiones.

Tarda unos 5 minutos. Los resultados quedan en `tests/stress/resultados/`, una
línea JSON por corrida.
