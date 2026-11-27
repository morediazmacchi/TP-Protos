/**
 * socks5nio.c  - controla el flujo de un proxy SOCKSv5 (sockets no bloqueantes)
 *
 * Basado en el ejemplo provisto por la cátedra.
 */
#include <stdio.h>
#include <stdlib.h>  // malloc
#include <string.h>  // memset
#include <errno.h>
#include <unistd.h>  // close

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>  // htons, sockaddr_in
#include <netdb.h>   // freeaddrinfo, getaddrinfo
#include <pthread.h> // hilo para resolver DNS
#include <time.h>    // timestamp del log de accesos

#include "hello.h"
#include "auth.h"
#include "request.h"
#include "users.h"
#include "metrics.h"
#include "buffer.h"
#include "stm.h"
#include "selector.h"
#include "socks5nio.h"

#define N(x) (sizeof(x)/sizeof((x)[0]))

/** tamaño de cada buffer de I/O por conexión */
#define BUFFER_SIZE 4096

/** máquina de estados general */
enum socks_v5state {
    /**
     * recibe el mensaje `hello' del cliente, y lo procesa
     *
     * Intereses:
     *     - OP_READ sobre client_fd
     *
     * Transiciones:
     *   - HELLO_READ  mientras el mensaje no esté completo
     *   - HELLO_WRITE cuando está completo
     *   - ERROR       ante cualquier error (IO/parseo)
     */
    HELLO_READ,

    /**
     * envía la respuesta del `hello' al cliente.
     *
     * Intereses:
     *     - OP_WRITE sobre client_fd
     *
     * Transiciones:
     *   - HELLO_WRITE  mientras queden bytes por enviar
     *   - AUTH_READ    cuando se enviaron todos los bytes y el método es USERPASS
     *   - DONE         cuando se enviaron todos los bytes y no hay método aceptable
     *   - ERROR        ante cualquier error de IO
     */
    HELLO_WRITE,

    /**
     * recibe el pedido de autenticación usuario/contraseña (RFC 1929)
     *
     * Intereses:
     *     - OP_READ sobre client_fd
     *
     * Transiciones:
     *   - AUTH_READ   mientras el mensaje no esté completo
     *   - AUTH_WRITE  cuando está completo (con éxito o no)
     *   - ERROR       ante cualquier error (IO/parseo)
     */
    AUTH_READ,

    /**
     * envía la respuesta de la autenticación
     *
     * Intereses:
     *     - OP_WRITE sobre client_fd
     *
     * Transiciones:
     *   - AUTH_WRITE  mientras queden bytes por enviar
     *   - DONE        cuando se enviaron todos los bytes
     *                 (si falló: el RFC pide cerrar la conexión;
     *                  si salió bien: TODO paso 3, REQUEST_READ)
     *   - ERROR       ante cualquier error de IO
     */
    AUTH_WRITE,

    /** lee el pedido: a dónde conectarse */
    REQUEST_READ,
    /** espera a que un hilo resuelva el nombre (FQDN -> IP) */
    REQUEST_RESOLV,
    /** espera que termine el connect() no bloqueante al destino */
    REQUEST_CONNECTING,
    /** envía la respuesta del pedido al cliente */
    REQUEST_WRITE,

    /** relay: copia bytes entre cliente y destino en ambos sentidos */
    COPY,

    // estados terminales
    DONE,
    ERROR,
};

////////////////////////////////////////////////////////////////////
// Definición de variables para cada estado

/** usado por HELLO_READ, HELLO_WRITE */
struct hello_st {
    /** buffers utilizados para I/O */
    buffer               *rb, *wb;
    struct hello_parser   parser;
    /** el método de autenticación seleccionado */
    uint8_t               method;
};

/** usado por AUTH_READ, AUTH_WRITE */
struct auth_st {
    /** buffers utilizados para I/O */
    buffer               *rb, *wb;
    struct auth_parser    parser;
    /** resultado de la autenticación (AUTH_STATUS_…) */
    uint8_t               status;
};

/** usado por REQUEST_READ, REQUEST_CONNECTING, REQUEST_WRITE */
struct request_st {
    buffer                 *rb, *wb;
    struct request_parser   parser;
    /** codigo de respuesta a enviar (REQUEST_REP_*) */
    uint8_t                 reply;
};

/** usado por COPY: una ficha por cada lado (cliente y destino) */
struct copy {
    /** fd de ESTE lado (apunta a client_fd u origin_fd) */
    int         *fd;
    /** leo del socket hacia rb; escribo al socket desde wb */
    buffer      *rb, *wb;
    /** qué sigo pudiendo hacer de este lado (OP_READ | OP_WRITE) */
    fd_interest  duplex;
    /** la ficha del otro lado */
    struct copy *other;
};

/*
 * Si bien cada estado tiene su propio struct que le da un alcance
 * acotado, disponemos de la siguiente estructura para hacer una única
 * alocación cuando recibimos la conexión.
 *
 * Se utiliza un contador de referencias (references) para saber cuando debemos
 * liberarlo finalmente, y un pool para reusar alocaciones previas.
 */
struct socks5 {
    /** información del cliente */
    struct sockaddr_storage       client_addr;
    socklen_t                     client_addr_len;
    int                           client_fd;

    /** resolución de la dirección del origin server */
    struct addrinfo              *origin_resolution;
    /** información del origin server */
    int                           origin_fd;

    /** requisito 4: cursor para ir probando las IPs resueltas de un FQDN */
    struct addrinfo              *conn_try;
    /** addrinfo "a mano" para el caso de IP directa (una sola dirección) */
    struct addrinfo               ip_ai;
    struct sockaddr_storage       ip_ss;

    /** maquinas de estados */
    struct state_machine          stm;

    /** usuario autenticado ('\0' si todavía no hay). Fuera de la union:
     *  lo necesitamos después del AUTH (log de accesos). */
    char                          username[USERS_MAX_LEN + 1];

    /** estados para el client_fd */
    union {
        struct hello_st           hello;
        struct auth_st            auth;
        struct request_st         request;
        struct copy               copy;
    } client;

    /** lado del destino para el relay (COPY) */
    struct copy                   orig_copy;

    /** buffers para ser usados read_buffer, write_buffer.*/
    uint8_t raw_buff_a[BUFFER_SIZE], raw_buff_b[BUFFER_SIZE];
    buffer read_buffer, write_buffer;

    /** cantidad de referencias a este objeto. si es uno se debe destruir */
    unsigned references;

    /** siguiente en el pool */
    struct socks5 *next;
};

/** obtiene el struct (socks5 *) desde la llave de selección  */
#define ATTACHMENT(key) ( (struct socks5 *)(key)->data)

////////////////////////////////////////////////////////////////////////////////
// HELLO
////////////////////////////////////////////////////////////////////////////////

/** callback del parser utilizado en `hello_read' */
static void
on_hello_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *selected  = p->data;

    // solo aceptamos usuario/contraseña: sin auth no podríamos saber
    // quién se conectó (log de accesos)
    if(SOCKS_HELLO_USERPASS == method) {
       *selected = method;
    }
}

/** inicializa las variables de los estados HELLO_… */
static void
hello_read_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct hello_st *d = &ATTACHMENT(key)->client.hello;

    d->rb                              = &(ATTACHMENT(key)->read_buffer);
    d->wb                              = &(ATTACHMENT(key)->write_buffer);
    d->method                          = SOCKS_HELLO_NO_ACCEPTABLE_METHODS;
    d->parser.data                     = &d->method;
    d->parser.on_authentication_method = on_hello_method;
    hello_parser_init(&d->parser);
}

/** lee todos los bytes del mensaje de tipo `hello' y inicia su proceso */
static unsigned
hello_read(struct selector_key *key) {
    struct hello_st *d = &ATTACHMENT(key)->client.hello;
    bool  error = false;
    size_t count;

    uint8_t *ptr = buffer_write_ptr(d->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        // 0: el cliente cerró la conexión; -1: error de I/O
        return ERROR;
    }
    buffer_write_adv(d->rb, n);

    const enum hello_state st = hello_consume(d->rb, &d->parser, &error);
    if(!hello_is_done(st, &error)) {
        // llegó una parte del mensaje: seguimos esperando
        return HELLO_READ;
    }
    if(error) {
        // no es SOCKSv5: no hay nada útil que responder
        return ERROR;
    }

    // armamos la respuesta, incluso si es 0xFF: el RFC pide avisarle
    // al cliente antes de cerrar (el ejemplo de la cátedra cerraba directo)
    if(-1 == hello_marshall(d->wb, d->method)) {
        return ERROR;
    }
    // antes de devolver HELLO_WRITE cambiamos el interés: HELLO_WRITE
    // solo sabe escribir, y un evento de lectura ahí haría abort()
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    return HELLO_WRITE;
}

/** envía la respuesta del `hello' */
static unsigned
hello_write(struct selector_key *key) {
    struct hello_st *d = &ATTACHMENT(key)->client.hello;
    size_t count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    // MSG_NOSIGNAL: si el cliente ya cerró, send devuelve -1 en vez de
    // matar el proceso con SIGPIPE
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        return ERROR;
    }
    buffer_read_adv(d->wb, n);

    if(buffer_can_read(d->wb)) {
        // escritura parcial: lo que falta sale en el próximo OP_WRITE
        return HELLO_WRITE;
    }
    if(d->method == SOCKS_HELLO_NO_ACCEPTABLE_METHODS) {
        // ya le avisamos que no hay método aceptable: cerramos
        return DONE;
    }
    // el cliente aceptó USERPASS: ahora nos manda usuario y contraseña
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
        return ERROR;
    }
    return AUTH_READ;
}

////////////////////////////////////////////////////////////////////////////////
// AUTH (RFC 1929)
////////////////////////////////////////////////////////////////////////////////

/** inicializa las variables de los estados AUTH_… */
static void
auth_read_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct auth_st *d = &ATTACHMENT(key)->client.auth;

    d->rb     = &(ATTACHMENT(key)->read_buffer);
    d->wb     = &(ATTACHMENT(key)->write_buffer);
    d->status = AUTH_STATUS_FAILURE;
    auth_parser_init(&d->parser);
}

/** lee el pedido de autenticación y verifica usuario y contraseña */
static unsigned
auth_read(struct selector_key *key) {
    struct socks5  *s = ATTACHMENT(key);
    struct auth_st *d = &s->client.auth;
    bool  error = false;
    size_t count;

    uint8_t *ptr = buffer_write_ptr(d->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        return ERROR;
    }
    buffer_write_adv(d->rb, n);

    const enum auth_state st = auth_consume(d->rb, &d->parser, &error);
    if(!auth_is_done(st, &error)) {
        return AUTH_READ;
    }
    if(error) {
        // la versión no es 0x01: no es RFC 1929
        return ERROR;
    }

    if(users_check(d->parser.username, d->parser.password)) {
        d->status = AUTH_STATUS_SUCCESS;
        // lo guardamos fuera de la union: al cambiar de estado se pisa
        strcpy(s->username, d->parser.username);
    } else {
        d->status = AUTH_STATUS_FAILURE;
    }
    // ya no necesitamos la contraseña: la borramos de la memoria
    auth_parser_close(&d->parser);

    if(-1 == auth_marshall(d->wb, d->status)) {
        return ERROR;
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    return AUTH_WRITE;
}

/** envía la respuesta de la autenticación */
static unsigned
auth_write(struct selector_key *key) {
    struct auth_st *d = &ATTACHMENT(key)->client.auth;
    size_t count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        return ERROR;
    }
    buffer_read_adv(d->wb, n);

    if(buffer_can_read(d->wb)) {
        return AUTH_WRITE;
    }
    if(d->status != AUTH_STATUS_SUCCESS) {
        // RFC 1929: si la autenticación falla, el servidor DEBE cerrar
        return DONE;
    }
    // autenticado: ahora el cliente manda el REQUEST (a dónde conectarse)
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
        return ERROR;
    }
    return REQUEST_READ;
}

////////////////////////////////////////////////////////////////////////////////
// Handlers top level (declaración adelantada: el REQUEST los usa al conectar)
////////////////////////////////////////////////////////////////////////////////

static void socksv5_read   (struct selector_key *key);
static void socksv5_write  (struct selector_key *key);
static void socksv5_block  (struct selector_key *key);
static void socksv5_close  (struct selector_key *key);
static void socksv5_done   (struct selector_key *key);

static const struct fd_handler socks5_handler = {
    .handle_read   = socksv5_read,
    .handle_write  = socksv5_write,
    .handle_close  = socksv5_close,
    .handle_block  = socksv5_block,
};

////////////////////////////////////////////////////////////////////////////////
// REQUEST (RFC 1928, secciones 4-6)
////////////////////////////////////////////////////////////////////////////////

static unsigned request_connect(struct selector_key *key);
static unsigned request_try_connect(struct selector_key *key);
static void    *request_resolv_blocking(void *data);

/** mapea un errno del connect a un código de respuesta SOCKS (REP) */
static uint8_t
errno_to_reply(const int e) {
    switch(e) {
        case 0:            return REQUEST_REP_SUCCESS;
        case ECONNREFUSED: return REQUEST_REP_CONN_REFUSED;
        case EHOSTUNREACH: return REQUEST_REP_HOST_UNREACHABLE;
        case ENETUNREACH:  return REQUEST_REP_NET_UNREACHABLE;
        case ETIMEDOUT:    return REQUEST_REP_TTL_EXPIRED;
        default:           return REQUEST_REP_GENERAL_FAILURE;
    }
}

/** inicializa el estado REQUEST_READ */
static void
request_read_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct request_st *d = &ATTACHMENT(key)->client.request;
    d->rb    = &(ATTACHMENT(key)->read_buffer);
    d->wb    = &(ATTACHMENT(key)->write_buffer);
    d->reply = REQUEST_REP_SUCCESS;
    request_parser_init(&d->parser);
}

/** deja la respuesta <reply> en el buffer del cliente y pasa a REQUEST_WRITE */
static unsigned
request_reply(struct selector_key *key, struct request_st *d, const uint8_t reply) {
    d->reply = reply;
    if(-1 == request_marshall(d->wb, reply, NULL, 0)) {
        return ERROR;
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    return REQUEST_WRITE;
}

/** lee el pedido del cliente (a dónde conectarse) */
static unsigned
request_read(struct selector_key *key) {
    struct request_st *d = &ATTACHMENT(key)->client.request;
    bool  error = false;
    size_t count;

    uint8_t *ptr = buffer_write_ptr(d->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        return ERROR;
    }
    buffer_write_adv(d->rb, n);

    const enum request_state st = request_consume(d->rb, &d->parser, &error);
    if(!request_is_done(st, &error)) {
        return REQUEST_READ;              // llegó una parte: seguimos esperando
    }
    if(error) {
        if(st == REQUEST_ERROR_UNSUPPORTED_VERSION) {
            return ERROR;   // no es SOCKS5: cerramos sin responder (como HELLO/AUTH)
        }
        return request_reply(key, d, REQUEST_REP_ATYP_NOT_SUPPORTED);
    }
    if(d->parser.cmd != REQUEST_CMD_CONNECT) {
        return request_reply(key, d, REQUEST_REP_CMD_NOT_SUPPORTED);
    }
    if(d->parser.atyp == REQUEST_ATYP_FQDN) {
        // es un nombre: lo resolvemos en un HILO aparte (getaddrinfo bloquea)
        struct selector_key *k = malloc(sizeof(*k));
        if(k == NULL) {
            return request_reply(key, d, REQUEST_REP_GENERAL_FAILURE);
        }
        memcpy(k, key, sizeof(*k));
        pthread_t tid;
        if(pthread_create(&tid, NULL, request_resolv_blocking, k) != 0) {
            free(k);
            return request_reply(key, d, REQUEST_REP_GENERAL_FAILURE);
        }
        // mientras el hilo resuelve, dejamos de leer del cliente
        if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_NOOP)) {
            return ERROR;
        }
        return REQUEST_RESOLV;
    }
    return request_connect(key);
}

/**
 * intenta el connect no bloqueante a la dirección actual (s->conn_try).
 * Si una no se puede ni arrancar, prueba la siguiente de la lista.
 * Requisito 4: si el FQDN resolvió a varias IPs, las vamos probando.
 */
static unsigned
request_try_connect(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    while(s->conn_try != NULL) {
        struct addrinfo *ai = s->conn_try;
        s->conn_try = ai->ai_next;          // la próxima vez, la siguiente dirección

        const int origin = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if(origin == -1) {
            continue;
        }
        if(selector_fd_set_nio(origin) == -1) {
            close(origin);
            continue;
        }
        const int c = connect(origin, ai->ai_addr, ai->ai_addrlen);
        if(c == 0 || (c == -1 && errno == EINPROGRESS)) {
            // arrancó: dejamos de leer al cliente y esperamos el OP_WRITE del origin
            if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_NOOP)) {
                close(origin);
                return ERROR;
            }
            if(SELECTOR_SUCCESS != selector_register(key->s, origin, &socks5_handler,
                                                     OP_WRITE, s)) {
                close(origin);
                return ERROR;
            }
            s->origin_fd   = origin;
            s->references += 1;             // ahora dos fds apuntan al struct
            return REQUEST_CONNECTING;
        }
        // falló al toque: probamos la siguiente dirección
        close(origin);
    }
    // se agotaron todas las direcciones posibles
    if(s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }
    return request_reply(key, d, REQUEST_REP_HOST_UNREACHABLE);
}

/** destino por IP directa: arma un addrinfo de una sola dirección y conecta */
static unsigned
request_connect(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    memset(&s->ip_ss, 0, sizeof(s->ip_ss));
    socklen_t len;
    if(d->parser.atyp == REQUEST_ATYP_IPV4) {
        struct sockaddr_in *a = (struct sockaddr_in *) &s->ip_ss;
        a->sin_family = AF_INET;
        memcpy(&a->sin_addr, d->parser.dst_addr, 4);
        a->sin_port   = htons(d->parser.dst_port);
        len           = sizeof(struct sockaddr_in);
    } else { // IPv6
        struct sockaddr_in6 *a = (struct sockaddr_in6 *) &s->ip_ss;
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_addr, d->parser.dst_addr, 16);
        a->sin6_port   = htons(d->parser.dst_port);
        len            = sizeof(struct sockaddr_in6);
    }
    // una sola dirección: la envolvemos en un addrinfo y usamos el mismo camino
    memset(&s->ip_ai, 0, sizeof(s->ip_ai));
    s->ip_ai.ai_family   = s->ip_ss.ss_family;
    s->ip_ai.ai_socktype = SOCK_STREAM;
    s->ip_ai.ai_addr     = (struct sockaddr *) &s->ip_ss;
    s->ip_ai.ai_addrlen  = len;
    s->ip_ai.ai_next     = NULL;

    s->conn_try = &s->ip_ai;
    return request_try_connect(key);
}

/** corre en un HILO aparte: resuelve el nombre (getaddrinfo bloquea) */
static void *
request_resolv_blocking(void *data) {
    struct selector_key *key = (struct selector_key *) data;
    struct socks5       *s   = ATTACHMENT(key);

    pthread_detach(pthread_self());
    s->origin_resolution = NULL;

    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,       // IPv4 o IPv6, lo que haya
        .ai_socktype = SOCK_STREAM,     // TCP
        .ai_flags    = 0,
        .ai_protocol = 0,
    };

    char port[6];                        // "65535" + '\0'
    snprintf(port, sizeof(port), "%u", s->client.request.parser.dst_port);

    getaddrinfo(s->client.request.parser.dst_addr, port, &hints,
                &s->origin_resolution);

    // le avisamos al selector que ya terminamos (dispara on_block_ready)
    selector_notify_block(key->s, key->fd);
    free(data);
    return NULL;
}

/** el hilo terminó: si resolvió, probamos conectar (la primera; si falla, las otras) */
static unsigned
request_resolv_done(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    if(s->origin_resolution == NULL) {
        return request_reply(key, d, REQUEST_REP_HOST_UNREACHABLE);
    }
    s->conn_try = s->origin_resolution;   // empezamos por la primera dirección
    return request_try_connect(key);
}

/** el connect no bloqueante terminó: si falló y quedan IPs, probamos otra */
static unsigned
request_connecting(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    int error = 0;
    socklen_t len = sizeof(error);
    if(getsockopt(s->origin_fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1) {
        error = errno;
    }

    if(error != 0) {
        // esta dirección no anduvo: tiramos este socket...
        selector_unregister_fd(key->s, s->origin_fd);  // llama al close -> baja una referencia
        close(s->origin_fd);
        s->origin_fd = -1;
        // ...y si quedan más direcciones, probamos la siguiente (requisito 4)
        if(s->conn_try != NULL) {
            return request_try_connect(key);
        }
        // no quedan más: le avisamos el error al cliente
        if(s->origin_resolution != NULL) {
            freeaddrinfo(s->origin_resolution);
            s->origin_resolution = NULL;
        }
        d->reply = errno_to_reply(error);
        if(-1 == request_marshall(d->wb, d->reply, NULL, 0)) {
            return ERROR;
        }
        if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_WRITE)) {
            return ERROR;
        }
        return REQUEST_WRITE;
    }

    // ÉXITO: ya conectamos
    d->reply = REQUEST_REP_SUCCESS;

    // dirección local que usamos para conectar (BND.ADDR del RFC)
    struct sockaddr_storage bnd;
    socklen_t bnd_len = sizeof(bnd);
    const struct sockaddr_storage *bnd_ptr = NULL;
    if(getsockname(s->origin_fd, (struct sockaddr *) &bnd, &bnd_len) == 0) {
        bnd_ptr = &bnd;
    }
    // ya conectamos: no necesitamos más la lista resuelta
    if(s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }

    // mientras armamos/enviamos la respuesta, el origin no nos interesa
    if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->origin_fd, OP_NOOP)) {
        return ERROR;
    }
    if(-1 == request_marshall(d->wb, d->reply, bnd_ptr, bnd_len)) {
        return ERROR;
    }
    if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_WRITE)) {
        return ERROR;
    }
    return REQUEST_WRITE;
}

/**
 * registra UNA línea en el log de accesos (requisito 8 del enunciado):
 * quién (usuario), a dónde (destino:puerto), cuándo (fecha) y cómo salió (status).
 * Formato (decisión de diseño): fecha  usuario  A  ip_cli  puerto_cli  destino  puerto  status
 */
static void
access_log_register(struct socks5 *s) {
    char when[32];
    const time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", &tmv);

    // IP y puerto del cliente
    char     cli_ip[INET6_ADDRSTRLEN] = "?";
    uint16_t cli_port = 0;
    if(s->client_addr.ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *) &s->client_addr;
        inet_ntop(AF_INET, &a->sin_addr, cli_ip, sizeof(cli_ip));
        cli_port = ntohs(a->sin_port);
    } else if(s->client_addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *) &s->client_addr;
        inet_ntop(AF_INET6, &a->sin6_addr, cli_ip, sizeof(cli_ip));
        cli_port = ntohs(a->sin6_port);
    }

    // destino: si fue un nombre lo logueamos tal cual; si fue IP, la pasamos a texto
    const struct request_parser *rp = &s->client.request.parser;
    char dst[256] = "?";
    if(rp->atyp == REQUEST_ATYP_FQDN) {
        snprintf(dst, sizeof(dst), "%s", rp->dst_addr);
    } else if(rp->atyp == REQUEST_ATYP_IPV4) {
        inet_ntop(AF_INET, rp->dst_addr, dst, sizeof(dst));
    } else if(rp->atyp == REQUEST_ATYP_IPV6) {
        inet_ntop(AF_INET6, rp->dst_addr, dst, sizeof(dst));
    }

    const char *user = (s->username[0] != '\0') ? s->username : "-";

    fprintf(stdout, "%s\t%s\tA\t%s\t%u\t%s\t%u\t0x%02X\n",
            when, user, cli_ip, cli_port, dst, rp->dst_port, s->client.request.reply);
    fflush(stdout);
}

/** envía la respuesta del REQUEST al cliente */
static unsigned
request_write(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;
    size_t count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(s->client_fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        return ERROR;
    }
    buffer_read_adv(d->wb, n);

    if(buffer_can_read(d->wb)) {
        return REQUEST_WRITE;            // escritura parcial
    }

    access_log_register(s);              // registramos el acceso (una vez, con el resultado)

    if(d->reply != REQUEST_REP_SUCCESS) {
        return DONE;                     // hubo error: ya avisamos, cerramos
    }
    // listo: arranca el relay (copia bytes en ambos sentidos)
    return COPY;
}

////////////////////////////////////////////////////////////////////////////////
// COPY (relay bidireccional cliente <-> destino)
////////////////////////////////////////////////////////////////////////////////

/** devuelve la ficha del lado que disparó el evento (cliente o destino) */
static struct copy *
copy_ptr(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    struct copy   *c = &s->client.copy;
    return (*c->fd == key->fd) ? c : c->other;
}

/** setea qué le interesa a un lado: leer si hay lugar, escribir si hay datos */
static fd_interest
copy_compute_interests(fd_selector s, struct copy *c) {
    fd_interest ret = OP_NOOP;
    if((c->duplex & OP_READ)  && buffer_can_write(c->rb)) {
        ret |= OP_READ;
    }
    if((c->duplex & OP_WRITE) && buffer_can_read(c->wb)) {
        ret |= OP_WRITE;
    }
    selector_set_interest(s, *c->fd, ret);
    return ret;
}

/** prepara las dos fichas al entrar a COPY */
static void
copy_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct socks5 *s = ATTACHMENT(key);

    struct copy *c = &s->client.copy;    // lado cliente
    c->fd     = &s->client_fd;
    c->rb     = &s->read_buffer;         // el cliente lee ACÁ   (cliente -> destino)
    c->wb     = &s->write_buffer;        // el cliente escribe DESDE acá (destino -> cliente)
    c->duplex = OP_READ | OP_WRITE;
    c->other  = &s->orig_copy;

    struct copy *o = &s->orig_copy;      // lado destino
    o->fd     = &s->origin_fd;
    o->rb     = &s->write_buffer;        // el destino lee ACÁ   (destino -> cliente)
    o->wb     = &s->read_buffer;         // el destino escribe DESDE acá (cliente -> destino)
    o->duplex = OP_READ | OP_WRITE;
    o->other  = &s->client.copy;

    copy_compute_interests(key->s, c);
    copy_compute_interests(key->s, o);
}

/**
 * cierra la escritura de un lado SOLO si ya no va a recibir más datos:
 * su buffer de salida está vacío Y quien lo llena ya dejó de leer.
 * Así no perdemos los últimos bytes (bug que marcó la review).
 */
static unsigned
copy_after(struct selector_key *key, struct copy *c) {
    struct copy *sides[2] = { c, c->other };
    for(int i = 0; i < 2; i++) {
        struct copy *x = sides[i];
        if((x->duplex & OP_WRITE)
           && !buffer_can_read(x->wb)            // no me queda nada por mandar
           && !(x->other->duplex & OP_READ)) {   // y quien me llena ya no lee
            shutdown(*x->fd, SHUT_WR);
            x->duplex &= ~OP_WRITE;
        }
    }
    copy_compute_interests(key->s, c);
    copy_compute_interests(key->s, c->other);
    if(c->duplex == OP_NOOP && c->other->duplex == OP_NOOP) {
        return DONE;
    }
    return COPY;
}

/** un lado tiene datos para leer: los metemos en su buffer */
static unsigned
copy_read(struct selector_key *key) {
    struct copy *c = copy_ptr(key);
    size_t size;
    uint8_t *ptr = buffer_write_ptr(c->rb, &size);
    const ssize_t n = recv(key->fd, ptr, size, 0);
    if(n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return COPY;                       // todavía no había nada; reintentamos luego
    }
    if(n <= 0) {
        // este lado no manda más: cerramos SOLO su lectura.
        // el otro lado terminará de drenar su buffer antes de cerrarse.
        c->duplex &= ~OP_READ;
        shutdown(*c->fd, SHUT_RD);
    } else {
        metrics_add_bytes((size_t) n);
        buffer_write_adv(c->rb, n);
    }
    return copy_after(key, c);
}

/** un lado se puede escribir: le mandamos lo que haya en su buffer de salida */
static unsigned
copy_write(struct selector_key *key) {
    struct copy *c = copy_ptr(key);
    size_t size;
    uint8_t *ptr = buffer_read_ptr(c->wb, &size);
    const ssize_t n = send(key->fd, ptr, size, MSG_NOSIGNAL);
    if(n == -1) {
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return COPY;                   // el socket no estaba listo; reintentamos
        }
        // error real: este lado queda inservible para escribir
        c->duplex &= ~OP_WRITE;
        shutdown(*c->fd, SHUT_WR);
    } else {
        buffer_read_adv(c->wb, n);
    }
    return copy_after(key, c);
}

/** definición de handlers para cada estado */
static const struct state_definition client_statbl[] = {
    {
        .state            = HELLO_READ,
        .on_arrival       = hello_read_init,
        .on_read_ready    = hello_read,
    }, {
        .state            = HELLO_WRITE,
        .on_write_ready   = hello_write,
    }, {
        .state            = AUTH_READ,
        .on_arrival       = auth_read_init,
        .on_read_ready    = auth_read,
    }, {
        .state            = AUTH_WRITE,
        .on_write_ready   = auth_write,
    }, {
        .state            = REQUEST_READ,
        .on_arrival       = request_read_init,
        .on_read_ready    = request_read,
    }, {
        .state            = REQUEST_RESOLV,
        .on_block_ready   = request_resolv_done,
    }, {
        .state            = REQUEST_CONNECTING,
        .on_write_ready   = request_connecting,
    }, {
        .state            = REQUEST_WRITE,
        .on_write_ready   = request_write,
    }, {
        .state            = COPY,
        .on_arrival       = copy_init,
        .on_read_ready    = copy_read,
        .on_write_ready   = copy_write,
    }, {
        .state            = DONE,
    }, {
        .state            = ERROR,
    }
};

////////////////////////////////////////////////////////////////////////////////
// Creación, destrucción y pool de `struct socks5'
////////////////////////////////////////////////////////////////////////////////

/** máxima cantidad de structs guardados para reusar */
static const unsigned  max_pool  = 50;
/** cantidad actual de structs en el pool */
static unsigned        pool_size = 0;
/** structs disponibles para reusar */
static struct socks5  *pool      = NULL;

static struct socks5 *
socks5_new(const int client_fd) {
    struct socks5 *ret;

    if(pool == NULL) {
        ret = malloc(sizeof(*ret));
    } else {
        ret       = pool;
        pool      = pool->next;
        pool_size--;
    }
    if(ret == NULL) {
        return NULL;
    }
    // un struct del pool viene con datos de la conexión anterior
    memset(ret, 0x00, sizeof(*ret));

    ret->origin_fd       = -1;
    ret->client_fd       = client_fd;
    ret->client_addr_len = sizeof(ret->client_addr);

    ret->stm.initial     = HELLO_READ;
    ret->stm.max_state   = N(client_statbl) - 1;   // último índice, no cantidad
    ret->stm.states      = client_statbl;
    stm_init(&ret->stm);

    buffer_init(&ret->read_buffer,  N(ret->raw_buff_a), ret->raw_buff_a);
    buffer_init(&ret->write_buffer, N(ret->raw_buff_b), ret->raw_buff_b);

    ret->references = 1;

    metrics_connection_opened();
    fprintf(stderr, "[metricas] + conexion   concurrentes=%lu historicas=%lu\n",
            metrics_get_concurrent(), metrics_get_historic());  // TEMP: hasta tener la mitad B
    return ret;
}

/** realmente destruye */
static void
socks5_destroy_(struct socks5* s) {
    if(s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = 0;
    }
    free(s);
}

/**
 * destruye un  `struct socks5', tiene en cuenta las referencias
 * y el pool de objetos.
 */
static void
socks5_destroy(struct socks5 *s) {
    if(s == NULL) {
        // nada para hacer
    } else if(s->references == 1) {
        metrics_connection_closed();
        fprintf(stderr, "[metricas] - conexion   concurrentes=%lu bytes=%lu\n",
                metrics_get_concurrent(), metrics_get_bytes());  // TEMP: hasta tener la mitad B
        if(pool_size < max_pool) {
            if(s->origin_resolution != NULL) {
                freeaddrinfo(s->origin_resolution);
                s->origin_resolution = NULL;
            }
            s->next = pool;
            pool    = s;
            pool_size++;
        } else {
            socks5_destroy_(s);
        }
    } else {
        s->references -= 1;
    }
}

void
socksv5_pool_destroy(void) {
    struct socks5 *next, *s;
    for(s = pool; s != NULL ; s = next) {
        next = s->next;
        free(s);
    }
    pool      = NULL;
    pool_size = 0;
}

////////////////////////////////////////////////////////////////////////////////
// Handlers top level de la conexión pasiva.
// son los que emiten los eventos a la maquina de estados.
////////////////////////////////////////////////////////////////////////////////

/* socksv5_* y socks5_handler se declararon más arriba (los usa el REQUEST) */

/** Intenta aceptar la nueva conexión entrante*/
void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage       client_addr;
    socklen_t                     client_addr_len = sizeof(client_addr);
    struct socks5                *state           = NULL;

    const int client = accept(key->fd, (struct sockaddr*) &client_addr,
                                                          &client_addr_len);
    if(client == -1) {
        goto fail;
    }
    if(selector_fd_set_nio(client) == -1) {
        goto fail;
    }
    state = socks5_new(client);
    if(state == NULL) {
        // sin un estado, nos es imposible manejarlo.
        goto fail;
    }
    memcpy(&state->client_addr, &client_addr, client_addr_len);
    state->client_addr_len = client_addr_len;

    // en SOCKS habla primero el cliente: arrancamos esperando para leer
    if(SELECTOR_SUCCESS != selector_register(key->s, client, &socks5_handler,
                                              OP_READ, state)) {
        goto fail;
    }
    return ;
fail:
    if(client != -1) {
        close(client);
    }
    socks5_destroy(state);
}

static void
socksv5_read(struct selector_key *key) {
    struct state_machine *stm   = &ATTACHMENT(key)->stm;
    const enum socks_v5state st = stm_handler_read(stm, key);

    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_write(struct selector_key *key) {
    struct state_machine *stm   = &ATTACHMENT(key)->stm;
    const enum socks_v5state st = stm_handler_write(stm, key);

    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_block(struct selector_key *key) {
    struct state_machine *stm   = &ATTACHMENT(key)->stm;
    const enum socks_v5state st = stm_handler_block(stm, key);

    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_close(struct selector_key *key) {
    socks5_destroy(ATTACHMENT(key));
}

static void
socksv5_done(struct selector_key* key) {
    // copiamos los fds antes: al desregistrar el primero el struct
    // puede volver al pool
    const int fds[] = {
        ATTACHMENT(key)->client_fd,
        ATTACHMENT(key)->origin_fd,
    };
    for(unsigned i = 0; i < N(fds); i++) {
        if(fds[i] != -1) {
            if(SELECTOR_SUCCESS != selector_unregister_fd(key->s, fds[i])) {
                abort();
            }
            close(fds[i]);
        }
    }
}
