#ifndef MGMT_H
#define MGMT_H

/*
 * mgmt.c -- servidor del protocolo de monitoreo y configuración
 * (ver doc/protocolo-management.md)
 */
#include "selector.h"

/** acepta una conexión en el socket pasivo de management */
void mgmt_passive_accept(struct selector_key *key);

#endif
