/**
 * auth.c -- parser del pedido de autenticación usuario/contraseña (RFC 1929)
 */
#include <string.h>

#include "auth.h"

void
auth_parser_init(struct auth_parser *p) {
    p->state       = AUTH_VERSION_ST;
    p->remaining   = 0;
    p->len         = 0;
    p->username[0] = '\0';
    p->password[0] = '\0';
}

enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b) {
    switch(p->state) {
        case AUTH_VERSION_ST:
            p->state = (b == AUTH_VERSION) ? AUTH_ULEN
                                           : AUTH_ERROR_UNSUPPORTED_VERSION;
            break;

        case AUTH_ULEN:
            p->remaining = b;
            p->len       = 0;
            // ULEN = 0 (usuario vacío): no hay bytes que leer, pasamos a PLEN.
            // Nunca va a coincidir con un usuario, así que falla la auth.
            p->state = (b == 0) ? AUTH_PLEN : AUTH_UNAME;
            break;

        case AUTH_UNAME:
            p->username[p->len++] = (char) b;
            p->remaining--;
            if(p->remaining == 0) {
                p->username[p->len] = '\0';
                p->state = AUTH_PLEN;
            }
            break;

        case AUTH_PLEN:
            p->remaining = b;
            p->len       = 0;
            p->state = (b == 0) ? AUTH_DONE : AUTH_PASSWD;
            break;

        case AUTH_PASSWD:
            p->password[p->len++] = (char) b;
            p->remaining--;
            if(p->remaining == 0) {
                p->password[p->len] = '\0';
                p->state = AUTH_DONE;
            }
            break;

        case AUTH_DONE:
        case AUTH_ERROR_UNSUPPORTED_VERSION:
            // estados finales: no cambian
            break;
    }
    return p->state;
}

bool
auth_is_done(const enum auth_state state, bool *errored) {
    bool ret = false;
    switch(state) {
        case AUTH_ERROR_UNSUPPORTED_VERSION:
            if(errored != NULL) {
                *errored = true;
            }
            ret = true;
            break;
        case AUTH_DONE:
            ret = true;
            break;
        default:
            ret = false;
            break;
    }
    return ret;
}

enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored) {
    enum auth_state st = p->state;
    bool done = auth_is_done(st, errored);

    while(!done && buffer_can_read(b)) {
        st   = auth_parser_feed(p, buffer_read(b));
        done = auth_is_done(st, errored);
    }
    return st;
}

void
auth_parser_close(struct auth_parser *p) {
    // no dejamos la contraseña dando vueltas en memoria (el struct se reusa)
    memset(p->password, 0, sizeof(p->password));
    memset(p->username, 0, sizeof(p->username));
}

int
auth_marshall(buffer *b, const uint8_t status) {
    size_t n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if(n < 2) {
        return -1;
    }
    buff[0] = AUTH_VERSION;
    buff[1] = status;
    buffer_write_adv(b, 2);
    return 2;
}
