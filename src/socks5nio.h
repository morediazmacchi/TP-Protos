#ifndef SOCKS5NIO_H
#define SOCKS5NIO_H

#include "selector.h"

/** handler de lectura del socket pasivo: acepta una conexión SOCKS nueva */
void socksv5_passive_accept(struct selector_key *key);

/** libera los structs que quedaron guardados en el pool */
void socksv5_pool_destroy(void);

void socksv5_timeouts(fd_selector selector);

#endif
