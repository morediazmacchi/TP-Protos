/**
 * mgmt.c -- servidor del protocolo de monitoreo y configuración.
 * Arranca en MGMT_WRITE porque el servidor saluda primero.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>   // strcasecmp
#include <stdarg.h>    // va_list, para reply()
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>    // close

#include <sys/socket.h>

#include "mgmt.h"
#include "buffer.h"
#include "stm.h"
#include "selector.h"
#include "users.h"
#include "metrics.h"

#define N(x) (sizeof(x)/sizeof((x)[0]))

/** largo máximo de una línea de comando (sin el \r\n) */
#define MGMT_LINE_MAX   512
/** buffer de entrada: los comandos son cortos */
#define MGMT_RBUF_SIZE  1024
/** buffer de salida: entra la lista completa de usuarios (64 * 257 bytes) */
#define MGMT_WBUF_SIZE  32768
/** máxima cantidad de palabras en un comando (ej: ADDUSER juan 1234) */
#define MGMT_MAX_ARGS   4

enum mgmt_state {
    /** manda el buffer de salida */
    MGMT_WRITE,
    /** lee y ejecuta comandos */
    MGMT_READ,
    MGMT_DONE,
    MGMT_ERROR,
};

/** todo lo de una conexión de administración */
struct mgmt {
    int                   fd;
    /** ¿ya mandó un AUTH válido? */
    bool                  authenticated;
    /** después de mandar la respuesta, cerrar (lo pide QUIT) */
    bool                  closing;

    /** la línea que se está armando, terminada en '\0' cuando está completa */
    char                  line[MGMT_LINE_MAX + 1];
    size_t                line_len;
    /** la línea superó MGMT_LINE_MAX: se descarta hasta el próximo \n */
    bool                  line_too_long;

    uint8_t               raw_rb[MGMT_RBUF_SIZE];
    uint8_t               raw_wb[MGMT_WBUF_SIZE];
    buffer                rb, wb;

    struct state_machine  stm;
};

#define ATTACHMENT(key) ((struct mgmt *)(key)->data)

#define MGMT_MAX_ADMINS 10

static struct {
    char name[USERS_MAX_LEN + 1];
    char pass[USERS_MAX_LEN + 1];
} admins[MGMT_MAX_ADMINS];
static size_t admins_count = 0;

bool
mgmt_admin_add(const char *name, const char *pass) {
    if(name == NULL || pass == NULL || admins_count == MGMT_MAX_ADMINS) {
        return false;
    }
    const size_t nlen = strlen(name);
    if(nlen == 0 || nlen > USERS_MAX_LEN || strlen(pass) > USERS_MAX_LEN) {
        return false;
    }
    for(size_t i = 0; i < admins_count; i++) {
        if(strcmp(admins[i].name, name) == 0) {
            return false;
        }
    }
    strcpy(admins[admins_count].name, name);
    strcpy(admins[admins_count].pass, pass);
    admins_count++;
    return true;
}

static bool
admin_check(const char *name, const char *pass) {
    for(size_t i = 0; i < admins_count; i++) {
        if(strcmp(admins[i].name, name) == 0 && strcmp(admins[i].pass, pass) == 0) {
            return true;
        }
    }
    return false;
}

////////////////////////////////////////////////////////////////////////////////
// Respuestas
////////////////////////////////////////////////////////////////////////////////

/** agrega texto con formato al buffer de salida (si no entra, se recorta) */
static void
reply(struct mgmt *m, const char *fmt, ...) {
    size_t n;
    char *p = (char *) buffer_write_ptr(&m->wb, &n);
    if(n == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(p, n, fmt, ap);
    va_end(ap);
    if(w < 0) {
        return;
    }
    if((size_t) w >= n) {
        w = (int) n - 1;        // vsnprintf recortó y dejó un '\0' al final
    }
    buffer_write_adv(&m->wb, w);
}

////////////////////////////////////////////////////////////////////////////////
// Comandos
////////////////////////////////////////////////////////////////////////////////

static void
cmd_auth(struct mgmt *m, int argc, char *argv[]) {
    if(argc != 3) {
        reply(m, "-ERR usage: AUTH <user> <password>\r\n");
    } else if(admin_check(argv[1], argv[2])) {
        m->authenticated = true;
        reply(m, "+OK authenticated\r\n");
    } else {
        reply(m, "-ERR invalid credentials\r\n");
    }
}

static void
cmd_stats(struct mgmt *m, int argc, char *argv[]) {
    (void) argv;
    if(argc != 1) {
        reply(m, "-ERR usage: STATS\r\n");
        return;
    }
    reply(m, "+OK historic=%lu concurrent=%lu bytes=%lu users=%zu\r\n",
          metrics_get_historic(), metrics_get_concurrent(),
          metrics_get_bytes(), users_count());
}

static void
cmd_users(struct mgmt *m, int argc, char *argv[]) {
    (void) argv;
    if(argc != 1) {
        reply(m, "-ERR usage: USERS\r\n");
        return;
    }
    // respuesta de varias líneas: termina con una línea que tiene solo "."
    const size_t n = users_count();
    reply(m, "+OK %zu users\r\n", n);
    for(size_t i = 0; i < n; i++) {
        reply(m, "%s\r\n", users_name_at(i));
    }
    reply(m, ".\r\n");
}

static void
cmd_adduser(struct mgmt *m, int argc, char *argv[]) {
    if(argc != 3) {
        reply(m, "-ERR usage: ADDUSER <user> <password>\r\n");
        return;
    }
    switch(users_add(argv[1], argv[2])) {
        case USERS_OK:      reply(m, "+OK user added\r\n");               break;
        case USERS_EXISTS:  reply(m, "-ERR user already exists\r\n");     break;
        case USERS_FULL:    reply(m, "-ERR user table is full\r\n");      break;
        default:            reply(m, "-ERR invalid user or password\r\n"); break;
    }
}

static void
cmd_deluser(struct mgmt *m, int argc, char *argv[]) {
    if(argc != 2) {
        reply(m, "-ERR usage: DELUSER <user>\r\n");
        return;
    }
    if(users_del(argv[1]) == USERS_OK) {
        reply(m, "+OK user deleted\r\n");
    } else {
        reply(m, "-ERR no such user\r\n");
    }
}

static void
cmd_help(struct mgmt *m, int argc, char *argv[]) {
    (void) argc;
    (void) argv;
    reply(m, "+OK commands: AUTH STATS USERS ADDUSER DELUSER HELP QUIT\r\n");
}

static void
cmd_quit(struct mgmt *m, int argc, char *argv[]) {
    (void) argc;
    (void) argv;
    reply(m, "+OK bye\r\n");
    m->closing = true;
}

/** tabla de comandos: nombre, función y si requiere estar autenticado */
static const struct {
    const char *name;
    void      (*run)(struct mgmt *m, int argc, char *argv[]);
    bool        needs_auth;
} commands[] = {
    { "AUTH",    cmd_auth,    false },
    { "HELP",    cmd_help,    false },
    { "QUIT",    cmd_quit,    false },
    { "STATS",   cmd_stats,   true  },
    { "USERS",   cmd_users,   true  },
    { "ADDUSER", cmd_adduser, true  },
    { "DELUSER", cmd_deluser, true  },
};

/** parte la línea en palabras y ejecuta el comando */
static void
execute(struct mgmt *m, char *line) {
    char *argv[MGMT_MAX_ARGS + 1];
    int   argc = 0;
    char *save = NULL;

    for(char *tok = strtok_r(line, " \t", &save);
        tok != NULL;
        tok = strtok_r(NULL, " \t", &save)) {
        if(argc == MGMT_MAX_ARGS + 1) {
            reply(m, "-ERR too many arguments\r\n");
            return;
        }
        argv[argc++] = tok;
    }
    if(argc == 0) {
        return;                       // línea vacía: se ignora, sin respuesta
    }

    for(size_t i = 0; i < N(commands); i++) {
        if(strcasecmp(argv[0], commands[i].name) == 0) {
            if(commands[i].needs_auth && !m->authenticated) {
                reply(m, "-ERR authentication required\r\n");
            } else {
                commands[i].run(m, argc, argv);
            }
            return;
        }
    }
    reply(m, "-ERR unknown command\r\n");
}

////////////////////////////////////////////////////////////////////////////////
// Lectura de líneas
////////////////////////////////////////////////////////////////////////////////

/** arma m->line hasta el '\n'; true si quedó una línea completa */
static bool
next_line(struct mgmt *m) {
    while(buffer_can_read(&m->rb)) {
        const char c = (char) buffer_read(&m->rb);
        if(c == '\n') {
            if(m->line_len > 0 && m->line[m->line_len - 1] == '\r') {
                m->line_len--;        // aceptamos \r\n y también \n solo
            }
            m->line[m->line_len] = '\0';
            return true;
        }
        if(m->line_len < MGMT_LINE_MAX) {
            m->line[m->line_len++] = c;
        } else {
            m->line_too_long = true;  // seguimos leyendo hasta el \n, sin guardar
        }
    }
    return false;
}

static unsigned
flush(struct selector_key *key) {
    struct mgmt *m = ATTACHMENT(key);
    size_t count;
    uint8_t *ptr = buffer_read_ptr(&m->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return MGMT_ERROR;
    }
    if(n > 0) {
        buffer_read_adv(&m->wb, n);
    }
    if(buffer_can_read(&m->wb)) {
        if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
            return MGMT_ERROR;
        }
        return MGMT_WRITE;
    }
    if(m->closing) {
        return MGMT_DONE;
    }
    return MGMT_READ;
}

/** ejecuta líneas hasta que una genera respuesta; el resto espera en el buffer */
static unsigned
process(struct selector_key *key) {
    struct mgmt *m = ATTACHMENT(key);

    while(next_line(m)) {
        if(m->line_too_long) {
            reply(m, "-ERR line too long\r\n");
        } else {
            execute(m, m->line);
        }
        m->line_len      = 0;
        m->line_too_long = false;

        if(buffer_can_read(&m->wb)) {
            const unsigned st = flush(key);
            if(st != MGMT_READ) {
                return st;
            }
        }
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
        return MGMT_ERROR;
    }
    return MGMT_READ;
}

////////////////////////////////////////////////////////////////////////////////
// Estados
////////////////////////////////////////////////////////////////////////////////

static unsigned
mgmt_read(struct selector_key *key) {
    struct mgmt *m = ATTACHMENT(key);
    size_t count;
    uint8_t *ptr = buffer_write_ptr(&m->rb, &count);
    const ssize_t n = recv(key->fd, ptr, count, 0);
    if(n <= 0) {
        return MGMT_DONE;             // el admin cerró la conexión (o error)
    }
    buffer_write_adv(&m->rb, n);
    return process(key);
}

static unsigned
mgmt_write(struct selector_key *key) {
    const unsigned st = flush(key);
    if(st != MGMT_READ) {
        return st;
    }
    return process(key);
}

static const struct state_definition mgmt_statbl[] = {
    { .state = MGMT_WRITE, .on_write_ready = mgmt_write },
    { .state = MGMT_READ,  .on_read_ready  = mgmt_read  },
    { .state = MGMT_DONE  },
    { .state = MGMT_ERROR },
};

////////////////////////////////////////////////////////////////////////////////
// Handlers del selector
////////////////////////////////////////////////////////////////////////////////

static void
mgmt_done(struct selector_key *key) {
    // desregistrar llama a mgmt_close, que libera todo
    selector_unregister_fd(key->s, key->fd);
}

static void
mgmt_handle_read(struct selector_key *key) {
    const enum mgmt_state st = stm_handler_read(&ATTACHMENT(key)->stm, key);
    if(st == MGMT_DONE || st == MGMT_ERROR) {
        mgmt_done(key);
    }
}

static void
mgmt_handle_write(struct selector_key *key) {
    const enum mgmt_state st = stm_handler_write(&ATTACHMENT(key)->stm, key);
    if(st == MGMT_DONE || st == MGMT_ERROR) {
        mgmt_done(key);
    }
}

static void
mgmt_close(struct selector_key *key) {
    struct mgmt *m = ATTACHMENT(key);
    close(m->fd);
    free(m);
}

static const struct fd_handler mgmt_handler = {
    .handle_read  = mgmt_handle_read,
    .handle_write = mgmt_handle_write,
    .handle_close = mgmt_close,
};

void
mgmt_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               addr_len = sizeof(addr);
    struct mgmt            *m        = NULL;

    const int fd = accept(key->fd, (struct sockaddr *) &addr, &addr_len);
    if(fd == -1) {
        return;
    }
    if(selector_fd_set_nio(fd) == -1) {
        goto fail;
    }
    m = calloc(1, sizeof(*m));        // calloc: todo arranca en 0 / false
    if(m == NULL) {
        goto fail;
    }
    m->fd = fd;
    buffer_init(&m->rb, N(m->raw_rb), m->raw_rb);
    buffer_init(&m->wb, N(m->raw_wb), m->raw_wb);

    m->stm.initial   = MGMT_WRITE;
    m->stm.max_state = N(mgmt_statbl) - 1;
    m->stm.states    = mgmt_statbl;
    stm_init(&m->stm);

    // habla primero el servidor: dejamos el saludo listo para mandar
    reply(m, "+OK socks5d management v1, AUTH required\r\n");

    if(SELECTOR_SUCCESS != selector_register(key->s, fd, &mgmt_handler, OP_WRITE, m)) {
        goto fail;
    }
    return;

fail:
    free(m);
    close(fd);
}
