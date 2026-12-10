# Protocolo de monitoreo y configuración del proxy SOCKS (versión 1)

Grupo 7 - Protocolos de Comunicación, ITBA, 2026/2

## 1. Introducción

Este documento define el protocolo que usa un administrador para consultar
las métricas de un servidor proxy SOCKSv5 y para agregar o borrar usuarios del
proxy sin reiniciarlo.

El documento alcanza para implementar un cliente o un servidor del protocolo.
No describe cómo está hecho el proxy por dentro.

## 2. Terminología

Las palabras "DEBE", "NO DEBE", "DEBERÍA", "NO DEBERÍA" y "PUEDE" se
interpretan como en el RFC 2119.

- **Servidor**: el proxy SOCKS, que además atiende este protocolo.
- **Cliente**: el programa que usa el administrador para hablar con el
  servidor.
- **Administrador**: quien puede autenticarse en este protocolo. Los
  administradores se definen al iniciar el servidor y no se pueden agregar ni
  borrar con este protocolo.
- **Usuario del proxy**: quien puede usar el proxy SOCKS. Un usuario del proxy
  NO es un administrador, aunque tenga el mismo nombre.

## 3. Transporte

El protocolo funciona sobre TCP. El servidor escucha en una dirección y un
puerto configurables; por defecto en `127.0.0.1`, puerto `8080`.

Se eligió TCP porque hace falta una sesión (el administrador se autentica una
vez y después manda varios comandos) y que los comandos lleguen completos y en
orden.

## 4. Formato de los mensajes

### 4.1 Líneas

Todo el protocolo es texto ASCII, organizado en líneas.

- Cada línea termina con CRLF (los bytes `0x0D 0x0A`). El servidor DEBE
  aceptar también líneas terminadas solo con LF (`0x0A`).
- El cliente NO DEBE mandar líneas de más de 510 bytes sin contar el fin de
  línea. Si una línea es demasiado larga, el servidor la descarta entera y
  responde `-ERR line too long`.

### 4.2 Comandos

Un comando es una línea con una o más palabras. Las palabras se separan con uno
o más espacios o tabulaciones. Los espacios al principio y al final de la línea
se ignoran.

```
COMANDO argumento1 argumento2
```

- La primera palabra es el nombre del comando. No distingue mayúsculas de
  minúsculas: `stats`, `Stats` y `STATS` son el mismo comando.
- Las demás palabras son los argumentos. Los argumentos sí distinguen
  mayúsculas de minúsculas.
- Como los espacios separan palabras, un argumento NO PUEDE contener espacios
  ni tabulaciones.
- Una línea vacía, o con solo espacios, se ignora y no tiene respuesta.

### 4.3 Respuestas

Cada comando tiene exactamente una respuesta. La primera línea de toda
respuesta empieza con uno de estos dos indicadores:

- `+OK`: el comando se ejecutó. Puede seguir un texto.
- `-ERR`: el comando no se ejecutó. Sigue un espacio y una descripción del
  error (ver sección 7).

El cliente DEBE decidir si el comando salió bien mirando solo el indicador.

La mayoría de las respuestas son de una sola línea. La respuesta de `USERS` es
la única de varias líneas: después de la primera línea vienen los datos, una
línea por dato, y termina con una línea que contiene únicamente un punto:

```
+OK 2 users
ana
juan
.
```

Para que esto no sea ambiguo, un nombre de usuario NO PUEDE ser `.`.

## 5. Sesión

```
   cliente se conecta
          │
          ▼
  el servidor saluda  ──►  NO AUTENTICADO ──── AUTH correcto ───►  AUTENTICADO
                               │                                       │
                               └────────── QUIT o cierre ──────────────┴──►  fin
```

1. Apenas se establece la conexión, habla primero el servidor, con un saludo
   de una línea que empieza con `+OK` e incluye la versión del protocolo:

   ```
   +OK socks5d management v1, AUTH required
   ```

   Un cliente que no reconoce la versión PUEDE cerrar la conexión.

2. La sesión empieza en estado NO AUTENTICADO. En ese estado solo se aceptan
   `AUTH`, `HELP` y `QUIT`. Cualquier otro comando conocido se responde con
   `-ERR authentication required`.

3. Con un `AUTH` correcto la sesión pasa a AUTENTICADO y queda así hasta el
   final. Un `AUTH` incorrecto no cambia el estado.

4. El cliente PUEDE mandar varios comandos seguidos sin esperar cada
   respuesta. El servidor DEBE ejecutarlos y responderlos en el mismo orden en
   que llegaron.

5. La sesión termina cuando el cliente manda `QUIT` (el servidor responde y
   cierra la conexión) o cuando cualquiera de los dos cierra la conexión.

## 6. Comandos

Si un comando recibe una cantidad incorrecta de argumentos, la respuesta es
`-ERR usage: ` seguido de la forma correcta del comando.

### 6.1 AUTH

```
AUTH <administrador> <contraseña>
```

Autentica la sesión como administrador. No requiere estar autenticado.

| Respuesta | Cuándo |
| --- | --- |
| `+OK authenticated` | El administrador existe y la contraseña es correcta |
| `-ERR invalid credentials` | En cualquier otro caso |

### 6.2 STATS

```
STATS
```

Devuelve las métricas del servidor. Requiere estar autenticado.

```
+OK historic=<n> concurrent=<n> bytes=<n> users=<n>
```

Después de `+OK` vienen pares `clave=valor` separados por un espacio. Los
valores son enteros decimales sin signo.

| Clave | Significado |
| --- | --- |
| `historic` | Conexiones SOCKS aceptadas desde que arrancó el servidor |
| `concurrent` | Conexiones SOCKS abiertas en este momento |
| `bytes` | Bytes transferidos entre clientes y destinos, sumando los dos sentidos, desde que arrancó el servidor |
| `users` | Cantidad de usuarios del proxy cargados |

Las métricas pueden perderse si el servidor se reinicia.

Una versión futura podría agregar claves nuevas. Un cliente DEBE ignorar las
claves que no conoce y NO DEBE depender del orden de los pares.

### 6.3 USERS

```
USERS
```

Lista los usuarios del proxy (no los administradores). Requiere estar
autenticado. Es una respuesta de varias líneas (sección 4.3):

```
+OK <n> users
<usuario 1>
...
<usuario n>
.
```

`<n>` es la cantidad de usuarios que siguen. Si no hay usuarios, la respuesta
es `+OK 0 users` seguida directamente de la línea `.`.

### 6.4 ADDUSER

```
ADDUSER <usuario> <contraseña>
```

Agrega un usuario del proxy. Desde ese momento puede autenticarse en el proxy
SOCKS. Requiere estar autenticado.

- El nombre tiene entre 1 y 255 bytes y no puede ser `.`.
- La contraseña tiene como máximo 255 bytes.
- Como la línea no puede superar 510 bytes, nombre y contraseña juntos no
  pueden superar 501 bytes.
- El servidor puede tener un máximo de usuarios; en la versión actual son 64.

| Respuesta | Cuándo |
| --- | --- |
| `+OK user added` | Se agregó |
| `-ERR user already exists` | Ya hay un usuario del proxy con ese nombre |
| `-ERR user table is full` | No hay lugar para más usuarios |
| `-ERR invalid user or password` | El nombre o la contraseña no cumplen las reglas de arriba |

### 6.5 DELUSER

```
DELUSER <usuario>
```

Borra un usuario del proxy. Las conexiones SOCKS que ese usuario ya tenía
abiertas no se cortan, pero no puede abrir conexiones nuevas. Requiere estar
autenticado.

| Respuesta | Cuándo |
| --- | --- |
| `+OK user deleted` | Se borró |
| `-ERR no such user` | No existe un usuario del proxy con ese nombre |

### 6.6 HELP

```
HELP
```

Lista los comandos disponibles. No requiere estar autenticado.

```
+OK commands: AUTH STATS USERS ADDUSER DELUSER HELP QUIT
```

### 6.7 QUIT

```
QUIT
```

Termina la sesión. No requiere estar autenticado. El servidor responde
`+OK bye` y cierra la conexión.

## 7. Errores

Errores que puede devolver cualquier comando:

| Respuesta | Cuándo |
| --- | --- |
| `-ERR unknown command` | El nombre del comando no existe |
| `-ERR authentication required` | El comando necesita una sesión autenticada |
| `-ERR usage: <forma correcta>` | Cantidad incorrecta de argumentos |
| `-ERR too many arguments` | La línea tiene más de 5 palabras |
| `-ERR line too long` | La línea es demasiado larga (sección 4.1) |

Los errores propios de cada comando están en la sección 6.

## 8. Ejemplo de sesión

`C:` es lo que manda el cliente y `S:` lo que responde el servidor.

```
S: +OK socks5d management v1, AUTH required
C: STATS
S: -ERR authentication required
C: AUTH admin secreto
S: +OK authenticated
C: STATS
S: +OK historic=4 concurrent=1 bytes=5000567 users=2
C: USERS
S: +OK 2 users
S: ana
S: juan
S: .
C: ADDUSER pedro 4321
S: +OK user added
C: DELUSER juan
S: +OK user deleted
C: deluser juan
S: -ERR no such user
C: QUIT
S: +OK bye
```

## 9. Consideraciones de seguridad

- Las credenciales viajan en texto plano, igual que en la autenticación de
  SOCKS5 (RFC 1929). Cualquiera que vea el tráfico puede leerlas. Por eso el
  servidor escucha por defecto solo en `127.0.0.1`, y NO DEBERÍA exponerse a
  otras redes sin un canal cifrado.
- Solo los administradores pueden usar los comandos que leen o cambian el
  estado del servidor. Un usuario del proxy no puede administrarlo.
