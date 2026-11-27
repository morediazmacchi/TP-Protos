#ifndef REQUEST_H
#define REQUEST_H

/**
 * request.c -- parser del pedido SOCKSv5 (RFC 1928, seccion 4)
 *
 * Cliente -> proxy:  VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
 *                     1  |  1  |  1  |  1   | variable |    2
 * Proxy -> cliente:  VER | REP | RSV | ATYP | BND.ADDR | BND.PORT
 *
 * Igual que hello.c y auth.c, el parser se alimenta de a un byte.
 * La novedad: el largo de DST.ADDR depende de ATYP (IPv4=4, IPv6=16,
 * FQDN=1 byte de largo + N).
 */
#include <stdint.h>
#include <stdbool.h>

#include <sys/socket.h>   // struct sockaddr_storage, socklen_t

#include "buffer.h"

#define REQUEST_VERSION_VAL   0x05

/* comandos (CMD) */
#define REQUEST_CMD_CONNECT   0x01
#define REQUEST_CMD_BIND      0x02
#define REQUEST_CMD_UDP       0x03

/* tipos de direccion (ATYP) */
#define REQUEST_ATYP_IPV4     0x01
#define REQUEST_ATYP_FQDN     0x03
#define REQUEST_ATYP_IPV6     0x04

/* codigos de respuesta (REP) */
#define REQUEST_REP_SUCCESS            0x00
#define REQUEST_REP_GENERAL_FAILURE    0x01
#define REQUEST_REP_NOT_ALLOWED        0x02
#define REQUEST_REP_NET_UNREACHABLE    0x03
#define REQUEST_REP_HOST_UNREACHABLE   0x04
#define REQUEST_REP_CONN_REFUSED       0x05
#define REQUEST_REP_TTL_EXPIRED        0x06
#define REQUEST_REP_CMD_NOT_SUPPORTED  0x07
#define REQUEST_REP_ATYP_NOT_SUPPORTED 0x08

/* un FQDN entra en 255 bytes; +1 para el '\0' */
#define REQUEST_MAX_ADDR_LEN  255

enum request_state {
    REQUEST_VERSION_ST,   // esperando VER
    REQUEST_CMD_ST,       // esperando CMD
    REQUEST_RSV_ST,       // esperando RSV
    REQUEST_ATYP_ST,      // esperando ATYP
    REQUEST_FQDN_LEN,     // (solo FQDN) esperando el byte de largo del nombre
    REQUEST_DSTADDR,      // leyendo la direccion, faltan `remaining` bytes
    REQUEST_DSTPORT,      // leyendo los 2 bytes del puerto
    REQUEST_DONE,
    REQUEST_ERROR_UNSUPPORTED_VERSION,
    REQUEST_ERROR_UNSUPPORTED_ATYP,
};

struct request_parser {
    /** resultado del parseo (publico) */
    uint8_t  cmd;                                 // comando pedido
    uint8_t  atyp;                                // tipo de direccion
    char     dst_addr[REQUEST_MAX_ADDR_LEN + 1];  // IPv4/IPv6 crudos, o FQDN con '\0'
    uint8_t  dst_addr_len;                        // cuantos bytes tiene dst_addr
    uint16_t dst_port;                            // puerto (en orden de host)

    /* privado */
    enum request_state state;
    uint8_t            remaining;                 // bytes que faltan del campo actual
    uint8_t            len;                       // bytes ya leidos del campo actual
};

/** deja el parser listo para leer un pedido nuevo */
void request_parser_init(struct request_parser *p);

/** procesa un byte y devuelve el estado nuevo */
enum request_state request_parser_feed(struct request_parser *p, const uint8_t b);

/** consume bytes del buffer hasta que el mensaje termina o el buffer se vacia */
enum request_state request_consume(buffer *b, struct request_parser *p, bool *errored);

/** terminó el mensaje? si terminó con error, pone *errored en true */
bool request_is_done(const enum request_state state, bool *errored);

/**
 * escribe la respuesta (VER REP RSV ATYP BND.ADDR BND.PORT) en el buffer.
 * Por simplicidad respondemos siempre con ATYP=IPv4 y BND = 0.0.0.0:0.
 * Devuelve los bytes escritos o -1 si no entran.
 */
int request_marshall(buffer *b, const uint8_t rep,
                     const struct sockaddr_storage *bnd, socklen_t bnd_len);

#endif
