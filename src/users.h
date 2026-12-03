#ifndef USERS_H
#define USERS_H

/*
 * users.c -- tabla de usuarios del proxy (en memoria).
 * Solo la usa el hilo del selector, no necesita locks.
 */
#include <stdbool.h>
#include <stddef.h>

#define USERS_MAX       64
#define USERS_MAX_LEN   255

enum users_status {
    USERS_OK,
    USERS_FULL,
    USERS_EXISTS,
    USERS_NOT_FOUND,
    USERS_INVALID,
};

/** copia name y pass a la tabla */
enum users_status users_add(const char *name, const char *pass);

enum users_status users_del(const char *name);

bool users_check(const char *name, const char *pass);

size_t users_count(void);

/** nombre del i-ésimo usuario cargado, o NULL */
const char *users_name_at(size_t i);

/** vacía la tabla (para tests) */
void users_clear(void);

#endif
