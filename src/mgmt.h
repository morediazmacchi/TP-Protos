#ifndef MGMT_H
#define MGMT_H

/**
 * mgmt.c -- servidor del protocolo de monitoreo y configuración
 *
 * Protocolo de texto orientado a líneas sobre TCP (ver
 * doc/protocolo-management.md). Corre en el mismo selector que el proxy,
 * así que también es no bloqueante.
 */
#include "selector.h"

/** handler de lectura del socket pasivo de management: acepta un admin */
void mgmt_passive_accept(struct selector_key *key);

#endif
