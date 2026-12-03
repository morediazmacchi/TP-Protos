#ifndef AUTH_H
#define AUTH_H

/*
 * auth.c -- parser de usuario/contraseña de SOCKSv5 (RFC 1929)
 *   cliente -> proxy: VER | ULEN | UNAME | PLEN | PASSWD
 *   proxy -> cliente: VER | STATUS
 */
#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"

#define AUTH_VERSION        0x01

#define AUTH_STATUS_SUCCESS 0x00
#define AUTH_STATUS_FAILURE 0x01

#define AUTH_MAX_LEN        255

enum auth_state {
    AUTH_VERSION_ST,
    AUTH_ULEN,
    AUTH_UNAME,
    AUTH_PLEN,
    AUTH_PASSWD,
    AUTH_DONE,
    AUTH_ERROR_UNSUPPORTED_VERSION,
};

struct auth_parser {
    char username[AUTH_MAX_LEN + 1];
    char password[AUTH_MAX_LEN + 1];

    /* privado */
    enum auth_state state;
    uint8_t         remaining;   // bytes que faltan del campo actual
    uint8_t         len;         // bytes leídos del campo actual
};

void auth_parser_init(struct auth_parser *p);

enum auth_state auth_parser_feed(struct auth_parser *p, const uint8_t b);

/** consume bytes hasta que termina el mensaje o se vacía el buffer */
enum auth_state auth_consume(buffer *b, struct auth_parser *p, bool *errored);

bool auth_is_done(const enum auth_state state, bool *errored);

/** borra usuario y contraseña del parser */
void auth_parser_close(struct auth_parser *p);

/** escribe VER STATUS; devuelve los bytes escritos o -1 si no entran */
int auth_marshall(buffer *b, const uint8_t status);

#endif
