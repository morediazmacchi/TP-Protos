#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>

/*
 * metrics.c -- contadores globales del proxy (viven en RAM, se resetean al reiniciar).
 * Single-thread: los toca solo el hilo principal, no hace falta lock.
 */

/** una conexión nueva entró: historicas++ y concurrentes++ */
void metrics_connection_opened(void);
/** una conexión se cerró: concurrentes-- */
void metrics_connection_closed(void);
/** bytes que pasaron por el relay */
void metrics_add_bytes(size_t n);

/* lecturas: las usa el protocolo de monitoreo (mitad B) */
unsigned long metrics_get_historic(void);
unsigned long metrics_get_concurrent(void);
unsigned long metrics_get_bytes(void);

#endif
