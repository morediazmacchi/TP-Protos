#include "metrics.h"

static struct {
    unsigned long historicas;    // total desde que arrancó el server
    unsigned long concurrentes;  // cuántas conexiones hay ahora mismo
    unsigned long bytes;         // bytes transferidos por el relay
} m = { 0, 0, 0 };

void
metrics_connection_opened(void) {
    m.historicas++;
    m.concurrentes++;
}

void
metrics_connection_closed(void) {
    if(m.concurrentes > 0) {
        m.concurrentes--;
    }
}

void
metrics_add_bytes(size_t n) {
    m.bytes += n;
}

unsigned long metrics_get_historic(void)   { return m.historicas;   }
unsigned long metrics_get_concurrent(void) { return m.concurrentes; }
unsigned long metrics_get_bytes(void)      { return m.bytes;        }
