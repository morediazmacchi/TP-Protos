# Protocolo de monitoreo y configuración de socks5d (v1)

## 1. Introducción

Este documento describe el protocolo que usa un administrador para consultar
las métricas de `socks5d` y manejar sus usuarios **sin reiniciar el servidor**
(requisitos 1.6, 1.7 y 2.5 del enunciado).

Las palabras "DEBE", "NO DEBE", "PUEDE" se interpretan como en el RFC 2119.

## 2. Transporte

- El protocolo corre sobre **TCP**: necesitamos que los comandos lleguen
  completos, en orden y una sola vez, y que haya una sesión (autenticarse una
  vez y después mandar varios comandos).
- Por defecto el servidor escucha en `127.0.0.1` puerto `8080`. Se cambia con
  `-L <dirección>` y `-P <puerto>`. Escuchar solo en loopback por defecto
  evita que se pueda administrar el proxy desde otra máquina.
- El servidor atiende las conexiones de management en el mismo selector que
  las del proxy: todas las operaciones son no bloqueantes.

## 3. Formato de los mensajes

- Es un protocolo **de texto**, orientado a líneas, en ASCII. Se eligió texto
  (y no binario) para poder probarlo y depurarlo escribiendo a mano con `nc`.
- Cada línea termina en `CRLF` (`\r\n`). El servidor también acepta `LF` solo.
- Una línea PUEDE tener como máximo 512 caracteres sin contar el fin de línea.
  Si es más larga, el servidor la descarta y responde `-ERR line too long`.
- Un comando es una palabra seguida de sus argumentos, separados por espacios
  o tabs. El nombre del comando no distingue mayúsculas y minúsculas
  (`stats` = `STATS`). Los argumentos sí.
- Las líneas vacías se ignoran (no tienen respuesta).

### 3.1 Respuestas

Cada comando tiene exactamente una respuesta, que empieza con:

- `+OK` si el comando se ejecutó, seguido de información.
- `-ERR` si no, seguido de una descripción del error.

Las respuestas de una línea terminan en ese `CRLF`. Las de **varias líneas**
(solo `USERS`) terminan con una línea que contiene únicamente un punto:
`.\r\n`, como en POP3.

## 4. Sesión

1. Al conectarse, **habla primero el servidor**, con un saludo:
   `+OK socks5d management v1, AUTH required`.
   La versión del protocolo va en el saludo: un cliente que no la reconozca
   puede cortar.
2. El cliente DEBE autenticarse con `AUTH` antes de usar cualquier comando
   salvo `AUTH`, `HELP` y `QUIT`. Si no lo hace, recibe
   `-ERR authentication required`.
3. El cliente PUEDE mandar varios comandos en la misma conexión, uno por línea.
   PUEDE mandarlos todos juntos sin esperar cada respuesta: el servidor los
   ejecuta y responde en orden.
4. La sesión termina con `QUIT` (el servidor responde y cierra) o cuando el
   cliente cierra la conexión.

## 5. Comandos

| Comando | Requiere AUTH | Respuesta OK | Errores posibles |
| --- | --- | --- | --- |
| `AUTH <usuario> <contraseña>` | no | `+OK authenticated` | `-ERR invalid credentials`, `-ERR usage: ...` |
| `STATS` | sí | `+OK historic=<n> concurrent=<n> bytes=<n> users=<n>` | `-ERR usage: ...` |
| `USERS` | sí | `+OK <n> users`, una línea por usuario y `.` | `-ERR usage: ...` |
| `ADDUSER <usuario> <contraseña>` | sí | `+OK user added` | `-ERR user already exists`, `-ERR user table is full`, `-ERR invalid user or password` |
| `DELUSER <usuario>` | sí | `+OK user deleted` | `-ERR no such user` |
| `HELP` | no | `+OK commands: ...` | — |
| `QUIT` | no | `+OK bye` (y el servidor cierra) | — |

Un comando desconocido responde `-ERR unknown command`. Un comando con una
cantidad incorrecta de argumentos responde `-ERR usage: <forma correcta>`.

### 5.1 Métricas (`STATS`)

| Campo | Significado |
| --- | --- |
| `historic` | Conexiones al proxy desde que arrancó el servidor |
| `concurrent` | Conexiones al proxy abiertas en este momento |
| `bytes` | Bytes transferidos por el proxy (en los dos sentidos) desde que arrancó |
| `users` | Usuarios cargados |

Las métricas son volátiles: se pierden al reiniciar el servidor (el enunciado
lo permite).

## 6. Autenticación

Los administradores son **distintos de los usuarios del proxy**. Se definen al
arrancar el servidor con `-a <usuario>:<contraseña>` (hasta 10) y solo ellos
pueden autenticarse con `AUTH`. Un usuario del proxy (`-u` o `ADDUSER`) no puede
administrar el servidor.

`ADDUSER`, `DELUSER` y `USERS` operan solo sobre los usuarios del proxy. Los
administradores no se pueden cambiar en tiempo de ejecución.

Las credenciales viajan **en texto plano**, igual que en SOCKS5 (RFC 1929).
Por eso el servicio escucha solo en `127.0.0.1` por defecto.

## 7. Ejemplo de sesión

```
S: +OK socks5d management v1, AUTH required
C: STATS
S: -ERR authentication required
C: AUTH admin secreto
S: +OK authenticated
C: STATS
S: +OK historic=4 concurrent=0 bytes=5000567 users=2
C: USERS
S: +OK 2 users
S: admin
S: juan
S: .
C: ADDUSER pedro 4321
S: +OK user added
C: DELUSER juan
S: +OK user deleted
C: QUIT
S: +OK bye
```

## 8. Cliente

`bin/client` implementa el protocolo: se conecta, se autentica como
administrador, manda un comando y muestra el resultado de forma legible (no la
respuesta cruda del protocolo). Valida el comando y sus argumentos antes de
conectarse.

```
client [-h] [-v] [-L <addr>] [-P <port>] -u <user>:<pass> <comando> [args...]

client -u admin:secreto stats
client -u admin:secreto users
client -u admin:secreto adduser pedro 4321
client -u admin:secreto deluser pedro
```

Ejemplo de salida de `stats`:

```
Conexiones históricas:   12
Conexiones concurrentes: 3
Bytes transferidos:      5000567 (4.77 MB)
Usuarios del proxy:      2
```

Sale con código 0 si la operación salió bien y 1 si no. Los errores se muestran
por salida de error (por ejemplo `Error: el usuario no existe`).

## 9. Posibles extensiones

- Cambiar en caliente otras configuraciones (tamaño de los buffers, timeouts).
- Agregar y borrar administradores en tiempo de ejecución.
- Más métricas: conexiones fallidas por código de error, autenticaciones
  fallidas, máximo de conexiones simultáneas.
