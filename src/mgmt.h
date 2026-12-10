#ifndef MGMT_H
#define MGMT_H

/*
 * mgmt.c -- servidor del protocolo de monitoreo y configuración
 * (ver doc/protocolo-management.md)
 */
#include <stdbool.h>

#include "selector.h"

/** acepta una conexión en el socket pasivo de management */
void mgmt_passive_accept(struct selector_key *key);

bool mgmt_admin_add(const char *name, const char *pass);

#endif
