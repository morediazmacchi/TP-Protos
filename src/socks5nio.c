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
#include <netdb.h>   // freeaddrinfo

#include "hello.h"
#include "auth.h"
#include "users.h"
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

    /** maquinas de estados */
    struct state_machine          stm;

    /** usuario autenticado ('\0' si todavía no hay). Fuera de la union:
     *  lo necesitamos después del AUTH (log de accesos). */
    char                          username[USERS_MAX_LEN + 1];

    /** estados para el client_fd */
    union {
        struct hello_st           hello;
        struct auth_st            auth;
    } client;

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
    // TODO paso 3: selector_set_interest_key(key, OP_READ) y pasar a REQUEST_READ
    return DONE;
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
