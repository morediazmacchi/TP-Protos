#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>

/* metrics.c -- contadores del proxy (se pierden al reiniciar) */

void metrics_connection_opened(void);
void metrics_connection_closed(void);
void metrics_add_bytes(size_t n);

unsigned long metrics_get_historic(void);
unsigned long metrics_get_concurrent(void);
unsigned long metrics_get_bytes(void);

#endif
