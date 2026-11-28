#ifndef USERS_H
#define USERS_H

/**
 * users.c -- usuarios habilitados para usar el proxy
 *
 * Tabla en memoria. La llenan los -u de la línea de comandos al arrancar,
 * la consulta el estado AUTH y (paso 6) la modifica el management.
 *
 * Todo corre en el hilo del selector, así que no hace falta sincronizar.
 */
#include <stdbool.h>
#include <stddef.h>

/** máxima cantidad de usuarios simultáneos */
#define USERS_MAX       64
/** largo máximo de usuario y contraseña (igual que en RFC 1929) */
#define USERS_MAX_LEN   255

enum users_status {
    USERS_OK,
    USERS_FULL,          // no hay más lugar
    USERS_EXISTS,        // ya hay un usuario con ese nombre
    USERS_NOT_FOUND,     // no existe (al borrar)
    USERS_INVALID,       // nombre vacío o demasiado largo
};

/** agrega un usuario. Copia los strings: el llamador puede liberarlos. */
enum users_status users_add(const char *name, const char *pass);

/** borra un usuario por nombre */
enum users_status users_del(const char *name);

/** ¿existe ese usuario con esa contraseña? */
bool users_check(const char *name, const char *pass);

/** cantidad de usuarios cargados */
size_t users_count(void);

/**
 * nombre del i-ésimo usuario cargado (0 <= i < users_count()), o NULL.
 * Sirve para recorrer la tabla sin exponerla (lo usa el management).
 */
const char *users_name_at(size_t i);

/** borra todos los usuarios (para tests) */
void users_clear(void);

#endif
