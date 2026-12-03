#ifndef REQUEST_H
#define REQUEST_H

/*
 * request.c -- parser del pedido SOCKSv5 (RFC 1928, sección 4)
 *   cliente -> proxy: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
 *   proxy -> cliente: VER | REP | RSV | ATYP | BND.ADDR | BND.PORT
 */
#include <stdint.h>
#include <stdbool.h>

#include <sys/socket.h>

#include "buffer.h"

#define REQUEST_VERSION_VAL   0x05

#define REQUEST_CMD_CONNECT   0x01
#define REQUEST_CMD_BIND      0x02
#define REQUEST_CMD_UDP       0x03

#define REQUEST_ATYP_IPV4     0x01
#define REQUEST_ATYP_FQDN     0x03
#define REQUEST_ATYP_IPV6     0x04

#define REQUEST_REP_SUCCESS            0x00
#define REQUEST_REP_GENERAL_FAILURE    0x01
#define REQUEST_REP_NOT_ALLOWED        0x02
#define REQUEST_REP_NET_UNREACHABLE    0x03
#define REQUEST_REP_HOST_UNREACHABLE   0x04
#define REQUEST_REP_CONN_REFUSED       0x05
#define REQUEST_REP_TTL_EXPIRED        0x06
#define REQUEST_REP_CMD_NOT_SUPPORTED  0x07
#define REQUEST_REP_ATYP_NOT_SUPPORTED 0x08

#define REQUEST_MAX_ADDR_LEN  255

enum request_state {
    REQUEST_VERSION_ST,
    REQUEST_CMD_ST,
    REQUEST_RSV_ST,
    REQUEST_ATYP_ST,
    REQUEST_FQDN_LEN,
    REQUEST_DSTADDR,
    REQUEST_DSTPORT,
    REQUEST_DONE,
    REQUEST_ERROR_UNSUPPORTED_VERSION,
    REQUEST_ERROR_UNSUPPORTED_ATYP,
};

struct request_parser {
    uint8_t  cmd;
    uint8_t  atyp;
    char     dst_addr[REQUEST_MAX_ADDR_LEN + 1];  // IP en binario, o FQDN terminado en '\0'
    uint8_t  dst_addr_len;
    uint16_t dst_port;                            // en orden de host

    /* privado */
    enum request_state state;
    uint8_t            remaining;
    uint8_t            len;
};

void request_parser_init(struct request_parser *p);

enum request_state request_parser_feed(struct request_parser *p, const uint8_t b);

/** consume bytes hasta que termina el mensaje o se vacía el buffer */
enum request_state request_consume(buffer *b, struct request_parser *p, bool *errored);

bool request_is_done(const enum request_state state, bool *errored);

/**
 * escribe la respuesta. Si bnd es NULL manda 0.0.0.0:0.
 * Devuelve los bytes escritos o -1 si no entran.
 */
int request_marshall(buffer *b, const uint8_t rep,
                     const struct sockaddr_storage *bnd, socklen_t bnd_len);

#endif
