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

#define MAX_CLIENTS 500

#define CONNECT_TIMEOUT 10

/** máquina de estados general */
enum socks_v5state {
    /** lee el saludo del cliente (OP_READ en client_fd) */
    HELLO_READ,

    /** responde el método elegido (OP_WRITE en client_fd) */
    HELLO_WRITE,

    /** lee usuario y contraseña, RFC 1929 (OP_READ en client_fd) */
    AUTH_READ,

    /** responde el resultado del AUTH (OP_WRITE en client_fd) */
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
 * Todo lo de una conexión, alocado una sola vez. Se libera cuando
 * references llega a 0 y se reusa a través del pool.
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

    /** próxima dirección a probar en el connect */
    struct addrinfo              *conn_try;
    /** addrinfo "a mano" para el caso de IP directa (una sola dirección) */
    struct addrinfo               ip_ai;
    struct sockaddr_storage       ip_ss;

    time_t                        connect_deadline;
    bool                          connecting;
    struct socks5                *conn_prev, *conn_next;

    /** maquinas de estados */
    struct state_machine          stm;

    /** usuario autenticado, fuera de la union porque lo usa el log */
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

static unsigned hello_write(struct selector_key *key);
static unsigned auth_write(struct selector_key *key);
static unsigned request_write(struct selector_key *key);
static void     auth_read_init(const unsigned state, struct selector_key *key);
static unsigned auth_process(struct selector_key *key);
static void     request_read_init(const unsigned state, struct selector_key *key);
static unsigned request_process(struct selector_key *key);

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

    // respondemos incluso con 0xFF: el RFC pide avisar antes de cerrar
    if(-1 == hello_marshall(d->wb, d->method)) {
        return ERROR;
    }
    // HELLO_WRITE solo maneja escritura
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    return hello_write(key);
}

/** envía la respuesta del `hello' */
static unsigned
hello_write(struct selector_key *key) {
    struct hello_st *d = &ATTACHMENT(key)->client.hello;
    size_t count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    // MSG_NOSIGNAL: evita SIGPIPE si el cliente ya cerró
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return HELLO_WRITE;
        }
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
    auth_read_init(AUTH_READ, key);
    return auth_process(key);
}

static void
log_now(char *when, const size_t len) {
    const time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    strftime(when, len, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

static void
log_client(const struct socks5 *s, char *ip, const size_t len, uint16_t *port) {
    *port = 0;
    if(s->client_addr.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *) &s->client_addr;
        inet_ntop(AF_INET, &a->sin_addr, ip, len);
        *port = ntohs(a->sin_port);
    } else if(s->client_addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) &s->client_addr;
        inet_ntop(AF_INET6, &a->sin6_addr, ip, len);
        *port = ntohs(a->sin6_port);
    }
}

static void
auth_log_failure(const struct socks5 *s, const char *user) {
    char when[32];
    log_now(when, sizeof(when));

    char     cli_ip[INET6_ADDRSTRLEN] = "?";
    uint16_t cli_port;
    log_client(s, cli_ip, sizeof(cli_ip), &cli_port);

    fprintf(stdout, "%s\t%s\tF\t%s\t%u\n",
            when, (user[0] != '\0') ? user : "-", cli_ip, cli_port);
    fflush(stdout);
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

static unsigned
auth_process(struct selector_key *key) {
    struct socks5  *s = ATTACHMENT(key);
    struct auth_st *d = &s->client.auth;
    bool  error = false;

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
        auth_log_failure(s, d->parser.username);
    }
    // ya no necesitamos la contraseña: la borramos de la memoria
    auth_parser_close(&d->parser);

    if(-1 == auth_marshall(d->wb, d->status)) {
        return ERROR;
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    return auth_write(key);
}

/** lee el pedido de autenticación y verifica usuario y contraseña */
static unsigned
auth_read(struct selector_key *key) {
    struct auth_st *d = &ATTACHMENT(key)->client.auth;
    size_t count;

    uint8_t *ptr = buffer_write_ptr(d->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        return ERROR;
    }
    buffer_write_adv(d->rb, n);
    return auth_process(key);
}

/** envía la respuesta de la autenticación */
static unsigned
auth_write(struct selector_key *key) {
    struct auth_st *d = &ATTACHMENT(key)->client.auth;
    size_t count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return AUTH_WRITE;
        }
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
    request_read_init(REQUEST_READ, key);
    return request_process(key);
}

////////////////////////////////////////////////////////////////////////////////
// Handlers top level (los usa el REQUEST al registrar el origin)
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
        case EAFNOSUPPORT: return REQUEST_REP_ATYP_NOT_SUPPORTED;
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
    // puede venir del evento del origin_fd: el interés va sobre client_fd
    if(SELECTOR_SUCCESS != selector_set_interest(key->s, ATTACHMENT(key)->client_fd, OP_WRITE)) {
        return ERROR;
    }
    return request_write(key);
}

static unsigned
request_process(struct selector_key *key) {
    struct request_st *d = &ATTACHMENT(key)->client.request;
    bool  error = false;

    const enum request_state st = request_consume(d->rb, &d->parser, &error);
    if(!request_is_done(st, &error)) {
        return REQUEST_READ;              // llegó una parte: seguimos esperando
    }
    if(error) {
        if(st == REQUEST_ERROR_UNSUPPORTED_VERSION) {
            return ERROR;   // no es SOCKS5: cerramos sin responder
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

/** lee el pedido del cliente (a dónde conectarse) */
static unsigned
request_read(struct selector_key *key) {
    struct request_st *d = &ATTACHMENT(key)->client.request;
    size_t count;

    uint8_t *ptr = buffer_write_ptr(d->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        return ERROR;
    }
    buffer_write_adv(d->rb, n);
    return request_process(key);
}

static struct socks5 *conn_list = NULL;

static void
conn_list_add(struct socks5 *s) {
    s->connect_deadline = time(NULL) + CONNECT_TIMEOUT;
    if(s->connecting) {
        return;
    }
    s->connecting = true;
    s->conn_prev  = NULL;
    s->conn_next  = conn_list;
    if(conn_list != NULL) {
        conn_list->conn_prev = s;
    }
    conn_list = s;
}

static void
conn_list_remove(struct socks5 *s) {
    if(!s->connecting) {
        return;
    }
    if(s->conn_prev != NULL) {
        s->conn_prev->conn_next = s->conn_next;
    } else {
        conn_list = s->conn_next;
    }
    if(s->conn_next != NULL) {
        s->conn_next->conn_prev = s->conn_prev;
    }
    s->connecting = false;
    s->conn_prev  = NULL;
    s->conn_next  = NULL;
}

/** connect no bloqueante a s->conn_try; si falla al toque prueba la siguiente */
static unsigned
request_try_connect(struct selector_key *key) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;
    int last_error = 0;

    while(s->conn_try != NULL) {
        struct addrinfo *ai = s->conn_try;
        s->conn_try = ai->ai_next;          // la próxima vez, la siguiente dirección

        const int origin = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if(origin == -1) {
            last_error = errno;
            continue;
        }
        if(selector_fd_set_nio(origin) == -1) {
            last_error = errno;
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
                return request_reply(key, d, REQUEST_REP_GENERAL_FAILURE);
            }
            s->origin_fd   = origin;
            s->references += 1;             // ahora dos fds apuntan al struct
            conn_list_add(s);
            return REQUEST_CONNECTING;
        }
        // falló al toque: probamos la siguiente dirección
        last_error = errno;
        close(origin);
    }
    // se agotaron todas las direcciones posibles
    if(s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }
    return request_reply(key, d, (last_error != 0) ? errno_to_reply(last_error)
                                                   : REQUEST_REP_HOST_UNREACHABLE);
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

/** el hilo terminó de resolver: probamos conectar */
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

static unsigned
request_connect_failed(struct selector_key *key, const int error) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    // esta dirección no anduvo: tiramos este socket...
    selector_unregister_fd(key->s, s->origin_fd);  // llama al close -> baja una referencia
    close(s->origin_fd);
    s->origin_fd = -1;
    // ...y probamos la siguiente dirección, si queda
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
    return request_write(key);
}

static unsigned
request_connect_timeout(struct selector_key *key) {
    return request_connect_failed(key, ETIMEDOUT);
}

static void
request_connecting_departure(const unsigned state, struct selector_key *key) {
    (void) state;
    conn_list_remove(ATTACHMENT(key));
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
        return request_connect_failed(key, error);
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
    return request_write(key);
}

/** log de accesos: fecha usuario A ip_cli puerto_cli destino puerto status */
static void
access_log_register(struct socks5 *s) {
    char when[32];
    log_now(when, sizeof(when));

    // IP y puerto del cliente
    char     cli_ip[INET6_ADDRSTRLEN] = "?";
    uint16_t cli_port;
    log_client(s, cli_ip, sizeof(cli_ip), &cli_port);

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
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return REQUEST_WRITE;
        }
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

/** hace shutdown(SHUT_WR) de un lado cuando ya mandó todo y no le llega más */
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

static void
copy_send(struct copy *c) {
    size_t size;
    uint8_t *ptr = buffer_read_ptr(c->wb, &size);
    const ssize_t n = send(*c->fd, ptr, size, MSG_NOSIGNAL);
    if(n == -1) {
        if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return;                        // el socket no estaba listo; reintentamos
        }
        // error real: este lado queda inservible para escribir
        c->duplex &= ~OP_WRITE;
        shutdown(*c->fd, SHUT_WR);
        c->other->duplex &= ~OP_READ;
        shutdown(*c->other->fd, SHUT_RD);
    } else {
        buffer_read_adv(c->wb, n);
    }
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
        // EOF: cerramos solo la lectura; el otro lado drena su buffer
        c->duplex &= ~OP_READ;
        shutdown(*c->fd, SHUT_RD);
    } else {
        metrics_add_bytes((size_t) n);
        buffer_write_adv(c->rb, n);
        if(c->other->duplex & OP_WRITE) {
            copy_send(c->other);
        }
    }
    return copy_after(key, c);
}

/** un lado se puede escribir: le mandamos lo que haya en su buffer de salida */
static unsigned
copy_write(struct selector_key *key) {
    struct copy *c = copy_ptr(key);
    copy_send(c);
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
        .on_read_ready    = auth_read,
    }, {
        .state            = AUTH_WRITE,
        .on_write_ready   = auth_write,
    }, {
        .state            = REQUEST_READ,
        .on_read_ready    = request_read,
    }, {
        .state            = REQUEST_RESOLV,
        .on_block_ready   = request_resolv_done,
    }, {
        .state            = REQUEST_CONNECTING,
        .on_write_ready   = request_connecting,
        .on_block_ready   = request_connect_timeout,
        .on_departure     = request_connecting_departure,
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

/** destruye un `struct socks5' teniendo en cuenta referencias y pool */
static void
socks5_destroy(struct socks5 *s) {
    if(s == NULL) {
        // nada para hacer
    } else if(s->references == 1) {
        conn_list_remove(s);
        metrics_connection_closed();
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
    if(metrics_get_concurrent() >= MAX_CLIENTS) {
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

void
socksv5_timeouts(fd_selector selector) {
    const time_t now = time(NULL);
    struct socks5 *next;
    for(struct socks5 *s = conn_list; s != NULL; s = next) {
        next = s->conn_next;
        if(s->connect_deadline <= now) {
            struct selector_key key = {
                .s    = selector,
                .fd   = s->client_fd,
                .data = s,
            };
            socksv5_block(&key);
        }
    }
}
