/**
 * request.c -- parser del pedido SOCKSv5 (RFC 1928)
 */
#include <string.h>
#include <netinet/in.h>   // sockaddr_in, sockaddr_in6

#include "request.h"

void
request_parser_init(struct request_parser *p) {
    p->state        = REQUEST_VERSION_ST;
    p->remaining    = 0;
    p->len          = 0;
    p->cmd          = 0;
    p->atyp         = 0;
    p->dst_addr_len = 0;
    p->dst_addr[0]  = '\0';
    p->dst_port     = 0;
}

enum request_state
request_parser_feed(struct request_parser *p, const uint8_t b) {
    switch(p->state) {
        case REQUEST_VERSION_ST:
            p->state = (b == REQUEST_VERSION_VAL) ? REQUEST_CMD_ST
                                                  : REQUEST_ERROR_UNSUPPORTED_VERSION;
            break;

        case REQUEST_CMD_ST:
            p->cmd   = b;           // guardamos el comando; la politica se decide afuera
            p->state = REQUEST_RSV_ST;
            break;

        case REQUEST_RSV_ST:
            // el RSV deberia ser 0x00; no cortamos por eso
            p->state = REQUEST_ATYP_ST;
            break;

        case REQUEST_ATYP_ST:
            p->atyp = b;
            p->len  = 0;
            switch(b) {
                case REQUEST_ATYP_IPV4:
                    p->remaining = 4;
                    p->state     = REQUEST_DSTADDR;
                    break;
                case REQUEST_ATYP_IPV6:
                    p->remaining = 16;
                    p->state     = REQUEST_DSTADDR;
                    break;
                case REQUEST_ATYP_FQDN:
                    p->state = REQUEST_FQDN_LEN;   // el proximo byte es el largo
                    break;
                default:
                    p->state = REQUEST_ERROR_UNSUPPORTED_ATYP;
                    break;
            }
            break;

        case REQUEST_FQDN_LEN:
            if(b == 0) {
                p->state = REQUEST_ERROR_UNSUPPORTED_ATYP;   // nombre vacio: invalido
            } else {
                p->remaining = b;      // el largo del nombre
                p->len       = 0;
                p->state     = REQUEST_DSTADDR;
            }
            break;

        case REQUEST_DSTADDR:
            p->dst_addr[p->len++] = (char) b;
            p->remaining--;
            if(p->remaining == 0) {
                p->dst_addr[p->len] = '\0';   // util si es FQDN (para getaddrinfo)
                p->dst_addr_len     = p->len;
                p->remaining        = 2;      // ahora vienen 2 bytes de puerto
                p->len              = 0;
                p->state            = REQUEST_DSTPORT;
            }
            break;

        case REQUEST_DSTPORT:
            // puerto en big-endian: primer byte el alto, segundo el bajo
            p->dst_port = (uint16_t)((p->dst_port << 8) | b);
            p->remaining--;
            if(p->remaining == 0) {
                p->state = REQUEST_DONE;
            }
            break;

        case REQUEST_DONE:
        case REQUEST_ERROR_UNSUPPORTED_VERSION:
        case REQUEST_ERROR_UNSUPPORTED_ATYP:
            // estados finales: no cambian
            break;
    }
    return p->state;
}

bool
request_is_done(const enum request_state state, bool *errored) {
    bool ret = false;
    switch(state) {
        case REQUEST_ERROR_UNSUPPORTED_VERSION:
        case REQUEST_ERROR_UNSUPPORTED_ATYP:
            if(errored != NULL) {
                *errored = true;
            }
            ret = true;
            break;
        case REQUEST_DONE:
            ret = true;
            break;
        default:
            ret = false;
            break;
    }
    return ret;
}

enum request_state
request_consume(buffer *b, struct request_parser *p, bool *errored) {
    enum request_state st = p->state;
    bool done = request_is_done(st, errored);

    while(!done && buffer_can_read(b)) {
        st   = request_parser_feed(p, buffer_read(b));
        done = request_is_done(st, errored);
    }
    return st;
}

int
request_marshall(buffer *b, const uint8_t rep,
                 const struct sockaddr_storage *bnd, socklen_t bnd_len) {
    (void) bnd_len;
    size_t n;
    uint8_t *buff = buffer_write_ptr(b, &n);

    uint8_t        atyp;
    const uint8_t *addr;
    size_t         addr_len;
    uint16_t       port;        // en orden de red (big-endian), como pide el RFC

    if(bnd != NULL && bnd->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *) bnd;
        atyp     = REQUEST_ATYP_IPV4;
        addr     = (const uint8_t *) &a->sin_addr;
        addr_len = 4;
        port     = a->sin_port;
    } else if(bnd != NULL && bnd->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) bnd;
        atyp     = REQUEST_ATYP_IPV6;
        addr     = (const uint8_t *) &a->sin6_addr;
        addr_len = 16;
        port     = a->sin6_port;
    } else {
        // sin direccion conocida (respuesta de error): 0.0.0.0:0
        static const uint8_t zero[4] = {0, 0, 0, 0};
        atyp     = REQUEST_ATYP_IPV4;
        addr     = zero;
        addr_len = 4;
        port     = 0;
    }

    const size_t total = 4 + addr_len + 2;   // VER REP RSV ATYP + BND.ADDR + BND.PORT
    if(n < total) {
        return -1;
    }
    buff[0] = REQUEST_VERSION_VAL;  // VER = 5
    buff[1] = rep;                  // REP
    buff[2] = 0x00;                 // RSV
    buff[3] = atyp;                 // ATYP real (IPv4 o IPv6)
    memcpy(buff + 4, addr, addr_len);          // BND.ADDR
    memcpy(buff + 4 + addr_len, &port, 2);     // BND.PORT (ya en orden de red)
    buffer_write_adv(b, total);
    return (int) total;
}
