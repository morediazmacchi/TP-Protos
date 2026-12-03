#ifndef HELLO_H
#define HELLO_H

/*
 * hello.c -- parser del saludo SOCKSv5 (RFC 1928, sección 3)
 *   cliente -> proxy: VER | NMETHODS | METHODS
 *   proxy -> cliente: VER | METHOD
 */
#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"

#define SOCKS_VERSION                         0x05

#define SOCKS_HELLO_NOAUTHENTICATION_REQUIRED 0x00
#define SOCKS_HELLO_USERPASS                  0x02
#define SOCKS_HELLO_NO_ACCEPTABLE_METHODS     0xFF

enum hello_state {
    HELLO_VERSION,
    HELLO_NMETHODS,
    HELLO_METHODS,
    HELLO_DONE,
    HELLO_ERROR_UNSUPPORTED_VERSION,
};

struct hello_parser {
    /** se llama por cada método que ofrece el cliente */
    void (*on_authentication_method)(struct hello_parser *parser, const uint8_t method);
    void *data;

    /* privado */
    enum hello_state state;
    uint8_t          remaining;
};

void hello_parser_init(struct hello_parser *p);

enum hello_state hello_parser_feed(struct hello_parser *p, const uint8_t b);

/** consume bytes hasta que termina el mensaje o se vacía el buffer */
enum hello_state hello_consume(buffer *b, struct hello_parser *p, bool *errored);

bool hello_is_done(const enum hello_state state, bool *errored);

/** escribe VER METHOD; devuelve los bytes escritos o -1 si no entran */
int hello_marshall(buffer *b, const uint8_t method);

#endif
