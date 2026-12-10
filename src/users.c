/**
 * users.c -- usuarios habilitados para usar el proxy
 */
#include <string.h>

#include "users.h"

struct user {
    bool used;
    char name[USERS_MAX_LEN + 1];
    char pass[USERS_MAX_LEN + 1];
};

/** la tabla: un arreglo fijo, sin malloc */
static struct user users[USERS_MAX];
static size_t      count = 0;

/** devuelve el índice del usuario o -1 si no existe */
static int
find(const char *name) {
    for(int i = 0; i < USERS_MAX; i++) {
        if(users[i].used && strcmp(users[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static bool
valid(const char *s, const bool may_be_empty) {
    if(s == NULL) {
        return false;
    }
    const size_t len = strlen(s);
    if(!may_be_empty && strcmp(s, ".") == 0) {
        return false;
    }
    return (may_be_empty || len > 0) && len <= USERS_MAX_LEN;
}

enum users_status
users_add(const char *name, const char *pass) {
    if(!valid(name, false) || !valid(pass, true)) {
        return USERS_INVALID;
    }
    if(find(name) != -1) {
        return USERS_EXISTS;
    }
    for(int i = 0; i < USERS_MAX; i++) {
        if(!users[i].used) {
            users[i].used = true;
            // los largos ya se validaron: entran con su '\0'
            strcpy(users[i].name, name);
            strcpy(users[i].pass, pass);
            count++;
            return USERS_OK;
        }
    }
    return USERS_FULL;
}

enum users_status
users_del(const char *name) {
    if(name == NULL) {
        return USERS_INVALID;
    }
    const int i = find(name);
    if(i == -1) {
        return USERS_NOT_FOUND;
    }
    // borramos los datos, no solo la marca: la contraseña no queda en memoria
    memset(&users[i], 0, sizeof(users[i]));
    count--;
    return USERS_OK;
}

bool
users_check(const char *name, const char *pass) {
    if(name == NULL || pass == NULL) {
        return false;
    }
    const int i = find(name);
    return i != -1 && strcmp(users[i].pass, pass) == 0;
}

size_t
users_count(void) {
    return count;
}

const char *
users_name_at(size_t i) {
    size_t k = 0;
    for(int j = 0; j < USERS_MAX; j++) {
        if(users[j].used) {
            if(k == i) {
                return users[j].name;
            }
            k++;
        }
    }
    return NULL;
}

void
users_clear(void) {
    memset(users, 0, sizeof(users));
    count = 0;
}
