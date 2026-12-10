/**
 * main.c - servidor proxy SOCKSv5 concurrente (un solo hilo + selector).
 * Basado en el ejemplo provisto por la cátedra.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>

#include <unistd.h>
#include <sys/types.h>   // socket
#include <sys/socket.h>  // socket
#include <netinet/in.h>
#include <netdb.h>       // getaddrinfo
#include <sys/resource.h> // setrlimit (limite de fds)

#include "args.h"
#include "users.h"
#include "selector.h"
#include "socks5nio.h"
#include "mgmt.h"
#include "metrics.h"

/** lo modifica el handler de señales: tiene que ser volatile sig_atomic_t */
static volatile sig_atomic_t done = 0;

static void
sigterm_handler(const int signal) {
    (void) signal;
    done = done + 1;
}

/**
 * socket pasivo no bloqueante en addr:port (IPv4 o IPv6; en IPv6 también
 * acepta IPv4). Devuelve el fd, o -1 con el motivo en *err_msg.
 */
static int
passive_socket(const char *addr, const unsigned short port, const char **err_msg) {
    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_flags    = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV,
    };
    char service[8];
    snprintf(service, sizeof(service), "%hu", port);

    struct addrinfo *res = NULL;
    if(0 != getaddrinfo(addr, service, &hints, &res)) {
        *err_msg = "invalid listen address";
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if(fd < 0) {
        *err_msg = "unable to create socket";
        goto fail;
    }

    // man 7 ip. permite reiniciar el server sin esperar a que se libere el puerto
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));
    if(res->ai_family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &(int){ 0 }, sizeof(int));
    }

    if(bind(fd, res->ai_addr, res->ai_addrlen) < 0) {
        *err_msg = "unable to bind socket";
        goto fail;
    }
    // cola grande: muchos clientes pueden conectarse a la vez
    if(listen(fd, SOMAXCONN) < 0) {
        *err_msg = "unable to listen";
        goto fail;
    }
    if(selector_fd_set_nio(fd) == -1) {
        *err_msg = "getting server socket flags";
        goto fail;
    }

    freeaddrinfo(res);
    return fd;

fail:
    if(fd >= 0) {
        close(fd);
    }
    freeaddrinfo(res);
    return -1;
}

int
main(const int argc, char **argv) {
    struct socks5args args;
    parse_args(argc, argv, &args);

    // cada conexión usa 2 fds: subimos el límite al máximo permitido
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rl.rlim_cur = rl.rlim_max;
        if(setrlimit(RLIMIT_NOFILE, &rl) != 0) {
            fprintf(stderr, "warning: no se pudo subir el limite de fds\n");
        }
    }

    // cargamos los usuarios de -u. parse_args deja en NULL los que no se usaron
    for(int i = 0; i < MAX_USERS && args.users[i].name != NULL; i++) {
        if(USERS_OK != users_add(args.users[i].name, args.users[i].pass)) {
            fprintf(stderr, "invalid or repeated user: %s\n", args.users[i].name);
            return 1;
        }
    }
    if(users_count() == 0) {
        fprintf(stderr, "warning: no users configured (-u user:pass), "
                        "nobody will be able to authenticate\n");
    }
    for(int i = 0; i < MAX_USERS && args.admins[i].name != NULL; i++) {
        if(!mgmt_admin_add(args.admins[i].name, args.admins[i].pass)) {
            fprintf(stderr, "invalid or repeated admin: %s\n", args.admins[i].name);
            return 1;
        }
    }
    if(args.admins[0].name == NULL) {
        fprintf(stderr, "warning: no admins configured (-a user:pass), "
                        "nobody will be able to use the management service\n");
    }

    // no tenemos nada que leer de stdin
    close(0);

    const char       *err_msg  = NULL;
    int               ret      = 0;
    selector_status   ss       = SELECTOR_SUCCESS;
    fd_selector       selector = NULL;

    int mng    = -1;
    int server = passive_socket(args.socks_addr, args.socks_port, &err_msg);
    if(server < 0 && strcmp(args.socks_addr, "::") == 0) {
        // la máquina no tiene IPv6: con el default caemos a solo IPv4
        args.socks_addr = "0.0.0.0";
        server = passive_socket(args.socks_addr, args.socks_port, &err_msg);
    }
    if(server < 0) {
        goto finally;
    }
    err_msg = NULL;
    fprintf(stdout, "Listening on %s port %hu\n", args.socks_addr, args.socks_port);

    // segundo socket pasivo: el servicio de management (-L / -P)
    mng = passive_socket(args.mng_addr, args.mng_port, &err_msg);
    if(mng < 0) {
        goto finally;
    }
    err_msg = NULL;
    fprintf(stdout, "Management on %s port %hu\n", args.mng_addr, args.mng_port);

    // registrar sigterm es útil para terminar el programa normalmente.
    // esto ayuda mucho en herramientas como valgrind.
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigterm_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);

    const struct selector_init conf = {
        .signal = SIGALRM,
        .select_timeout = {
            .tv_sec  = 1,
            .tv_nsec = 0,
        },
    };
    if(0 != selector_init(&conf)) {
        err_msg = "initializing selector";
        goto finally;
    }

    selector = selector_new(1024);
    if(selector == NULL) {
        err_msg = "unable to create selector";
        goto finally;
    }
    const struct fd_handler socksv5 = {
        .handle_read       = socksv5_passive_accept,
        .handle_write      = NULL,
        .handle_close      = NULL, // nada que liberar
    };
    ss = selector_register(selector, server, &socksv5, OP_READ, NULL);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "registering fd";
        goto finally;
    }
    const struct fd_handler management = {
        .handle_read       = mgmt_passive_accept,
        .handle_write      = NULL,
        .handle_close      = NULL, // nada que liberar
    };
    ss = selector_register(selector, mng, &management, OP_READ, NULL);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "registering management fd";
        goto finally;
    }
    bool draining = false;
    while(done < 2) {
        err_msg = NULL;
        ss = selector_select(selector);
        if(ss != SELECTOR_SUCCESS) {
            err_msg = "serving";
            goto finally;
        }
        socksv5_timeouts(selector);
        if(done > 0 && !draining) {
            draining = true;
            selector_unregister_fd(selector, server);
            close(server);
            server = -1;
            fprintf(stderr, "shutting down: waiting for %lu active connections "
                            "(signal again to force)\n", metrics_get_concurrent());
        }
        if(draining && metrics_get_concurrent() == 0) {
            break;
        }
    }

finally:
    if(ss != SELECTOR_SUCCESS) {
        fprintf(stderr, "%s: %s\n", (err_msg == NULL) ? "": err_msg,
                                  ss == SELECTOR_IO
                                      ? strerror(errno)
                                      : selector_error(ss));
        ret = 2;
    } else if(err_msg) {
        perror(err_msg);
        ret = 1;
    }
    if(selector != NULL) {
        selector_destroy(selector);
    }
    selector_close();

    socksv5_pool_destroy();

    if(server >= 0) {
        close(server);
    }
    if(mng >= 0) {
        close(mng);
    }
    return ret;
}
