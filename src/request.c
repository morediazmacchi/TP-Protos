/**
 * request.c -- parser del pedido SOCKSv5 (RFC 1928)
 */
#include <string.h>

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
request_marshall(buffer *b, const uint8_t rep) {
    size_t n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    // VER REP RSV ATYP(IPv4) BND.ADDR(4) BND.PORT(2) = 10 bytes
    if(n < 10) {
        return -1;
    }
    buff[0] = REQUEST_VERSION_VAL;  // VER = 5
    buff[1] = rep;                  // REP
    buff[2] = 0x00;                 // RSV
    buff[3] = REQUEST_ATYP_IPV4;    // ATYP = IPv4
    buff[4] = 0x00;                 // BND.ADDR = 0.0.0.0
    buff[5] = 0x00;
    buff[6] = 0x00;
    buff[7] = 0x00;
    buff[8] = 0x00;                 // BND.PORT = 0
    buff[9] = 0x00;
    buffer_write_adv(b, 10);
    return 10;
}
