#ifndef AUTH_H
#define AUTH_H

/**
 * auth.c -- parser del pedido de autenticación usuario/contraseña
 *           de SOCKSv5 (RFC 1929)
 *
 * Cliente -> proxy:  VER | ULEN | UNAME | PLEN | PASSWD
 *                     1  |  1   | 1-255 |  1   | 1-255
 * Proxy -> cliente:  VER | STATUS
 *
 * VER es 0x01: es la versión del subprotocolo de autenticación,
 * no la de SOCKS (0x05).
 *
 * Igual que hello.c, el parser se alimenta de a un byte.
 */
#include <stdint.h>
#include <stdbool.h>

#include "buffer.h"

#define AUTH_VERSION        0x01

#define AUTH_STATUS_SUCCESS 0x00
#define AUTH_STATUS_FAILURE 0x01

/** largo máximo de usuario y contraseña: el largo viaja en 1 byte */
#define AUTH_MAX_LEN        255

enum auth_state {
    AUTH_VERSION_ST,     // esperando VER
    AUTH_ULEN,           // esperando ULEN
    AUTH_UNAME,          // leyendo el usuario, faltan `remaining` bytes
    AUTH_PLEN,           // esperando PLEN
    AUTH_PASSWD,         // leyendo la contraseña, faltan `remaining` bytes
    AUTH_DONE,           // mensaje completo
    AUTH_ERROR_UNSUPPORTED_VERSION,
};

struct auth_parser {
    /** usuario y contraseña leídos, terminados en '\0' (listos para strcmp) */
    char username[AUTH_MAX_LEN + 1];
    char password[AUTH_MAX_LEN + 1];

    /* privado */
    enum auth_state state;
    uint8_t         remaining;   // bytes que faltan del campo actual
    uint8_t         len;         // bytes ya leídos del campo actual
};

/** deja el parser listo para leer un pedido nuevo */
void auth_parser_init(struct auth_parser *p);

/** procesa un byte y devuelve el estado nuevo */
enum auth_state auth_parser_feed(struct auth_parser *p, const uint8_t b);

/**
 * consume bytes del buffer hasta que el mensaje termina o el buffer se vacía.
 * Los bytes que vengan después quedan en el buffer.
 */
enum auth_state auth_consume(buffer *b, struct auth_parser *p, bool *errored);

/** ¿terminó el mensaje? si terminó con error, pone *errored en true */
bool auth_is_done(const enum auth_state state, bool *errored);

/** borra usuario y contraseña de la memoria del parser */
void auth_parser_close(struct auth_parser *p);

/**
 * escribe la respuesta (VER STATUS) en el buffer.
 * Devuelve los bytes escritos o -1 si no entran.
 */
int auth_marshall(buffer *b, const uint8_t status);

#endif
