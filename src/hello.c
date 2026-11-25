/**
 * hello.c -- parser del mensaje de saludo de SOCKSv5
 */
#include "hello.h"

void
hello_parser_init(struct hello_parser *p) {
    p->state     = HELLO_VERSION;
    p->remaining = 0;
}

enum hello_state
hello_parser_feed(struct hello_parser *p, const uint8_t b) {
    switch(p->state) {
        case HELLO_VERSION:
            p->state = (b == SOCKS_VERSION) ? HELLO_NMETHODS
                                            : HELLO_ERROR_UNSUPPORTED_VERSION;
            break;

        case HELLO_NMETHODS:
            p->remaining = b;
            // NMETHODS = 0: no ofrece nada, el mensaje ya terminó
            p->state = (b == 0) ? HELLO_DONE : HELLO_METHODS;
            break;

        case HELLO_METHODS:
            if(p->on_authentication_method != NULL) {
                p->on_authentication_method(p, b);
            }
            p->remaining--;
            if(p->remaining == 0) {
                p->state = HELLO_DONE;
            }
            break;

        case HELLO_DONE:
        case HELLO_ERROR_UNSUPPORTED_VERSION:
            // estados finales: no cambian
            break;
    }
    return p->state;
}

bool
hello_is_done(const enum hello_state state, bool *errored) {
    bool ret = false;
    switch(state) {
        case HELLO_ERROR_UNSUPPORTED_VERSION:
            if(errored != NULL) {
                *errored = true;
            }
            ret = true;
            break;
        case HELLO_DONE:
            ret = true;
            break;
        default:
            ret = false;
            break;
    }
    return ret;
}

enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored) {
    enum hello_state st = p->state;
    bool done = hello_is_done(st, errored);

    // paramos al terminar el mensaje, no al vaciar el buffer: si el cliente
    // mandó el saludo y el AUTH juntos, el AUTH queda para el próximo estado
    while(!done && buffer_can_read(b)) {
        st   = hello_parser_feed(p, buffer_read(b));
        done = hello_is_done(st, errored);
    }
    return st;
}

int
hello_marshall(buffer *b, const uint8_t method) {
    size_t n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if(n < 2) {
        return -1;
    }
    buff[0] = SOCKS_VERSION;
    buff[1] = method;
    buffer_write_adv(b, 2);
    return 2;
}
