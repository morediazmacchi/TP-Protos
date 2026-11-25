#ifndef HELLO_H
#define HELLO_H

/**
 * hello.c -- parser del mensaje de saludo de SOCKSv5 (RFC 1928, sección 3)
 *
 * Cliente -> proxy:  VER | NMETHODS | METHODS (NMETHODS bytes)
 * Proxy -> cliente:  VER | METHOD
 *
 * El parser se alimenta de a un byte, así soporta que el mensaje llegue
 * partido en varios recv().
 */
#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"

#define SOCKS_VERSION                         0x05

#define SOCKS_HELLO_NOAUTHENTICATION_REQUIRED 0x00
#define SOCKS_HELLO_USERPASS                  0x02
#define SOCKS_HELLO_NO_ACCEPTABLE_METHODS     0xFF

enum hello_state {
    HELLO_VERSION,       // esperando VER
    HELLO_NMETHODS,      // esperando NMETHODS
    HELLO_METHODS,       // leyendo métodos, quedan `remaining`
    HELLO_DONE,          // mensaje completo
    HELLO_ERROR_UNSUPPORTED_VERSION,
};

struct hello_parser {
    /** se llama una vez por cada método que ofrece el cliente */
    void (*on_authentication_method)(struct hello_parser *parser, const uint8_t method);
    /** dato para el callback (ej: dónde guardar el método elegido) */
    void *data;

    /* privado */
    enum hello_state state;
    uint8_t          remaining;
};

/** deja el parser listo para leer un saludo nuevo */
void hello_parser_init(struct hello_parser *p);

/** procesa un byte y devuelve el estado nuevo */
enum hello_state hello_parser_feed(struct hello_parser *p, const uint8_t b);

/**
 * consume bytes del buffer hasta que el mensaje termina o el buffer se vacía.
 * Los bytes que vengan después del saludo quedan en el buffer.
 * Si el mensaje terminó con error, pone *errored en true.
 */
enum hello_state hello_consume(buffer *b, struct hello_parser *p, bool *errored);

/** ¿terminó el mensaje? si terminó con error, pone *errored en true */
bool hello_is_done(const enum hello_state state, bool *errored);

/**
 * escribe la respuesta (VER METHOD) en el buffer.
 * Devuelve los bytes escritos o -1 si no entran.
 */
int hello_marshall(buffer *b, const uint8_t method);

#endif
