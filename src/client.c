/**
 * client.c -- cliente del protocolo de monitoreo y configuración de socks5d
 *
 * Uso:
 *   client [-h] [-v] [-L <addr>] [-P <port>] -u <user>:<pass> <comando> [args...]
 *
 * Ejemplos:
 *   client -u admin:1234 stats
 *   client -u admin:1234 users
 *   client -u admin:1234 adduser pedro 4321
 *   client -u admin:1234 deluser pedro
 *
 * Se conecta, se autentica, manda UN comando, imprime la respuesta y cierra.
 * Al ser un programa interactivo de un solo usuario, usa sockets bloqueantes:
 * el requisito de no bloquear es del servidor.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>   // strcasecmp
#include <errno.h>
#include <unistd.h>    // getopt, close

#include <sys/socket.h>
#include <netdb.h>

#define DEFAULT_ADDR "127.0.0.1"
#define DEFAULT_PORT "8080"
#define LINE_MAX_LEN 1024

static void
usage(const char *progname) {
    fprintf(stderr,
        "Usage: %s [OPTION]... -u <user>:<pass> <command> [args...]\n"
        "\n"
        "   -h               Imprime la ayuda y termina.\n"
        "   -L <conf addr>   Dirección del servicio de management (default " DEFAULT_ADDR ").\n"
        "   -P <conf port>   Puerto del servicio de management (default " DEFAULT_PORT ").\n"
        "   -u <user>:<pass> Credenciales de administración.\n"
        "   -v               Imprime información sobre la versión y termina.\n"
        "\n"
        "Comandos:\n"
        "   stats                     métricas del servidor\n"
        "   users                     lista de usuarios\n"
        "   adduser <user> <pass>     agrega un usuario\n"
        "   deluser <user>            borra un usuario\n"
        "\n",
        progname);
}

static void
version(void) {
    fprintf(stderr, "socks5d management client version 0.1\n"
                    "ITBA Protocolos de Comunicación 2026/2 -- Grupo 7\n"
                    "Licencia: MIT (ver archivo LICENSE)\n");
}

/** se conecta a addr:port (IPv4 o IPv6). Devuelve el fd o -1 */
static int
connect_to(const char *addr, const char *port) {
    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
    };
    struct addrinfo *res = NULL;
    const int e = getaddrinfo(addr, port, &hints, &res);
    if(e != 0) {
        fprintf(stderr, "%s: %s\n", addr, gai_strerror(e));
        return -1;
    }
    int fd = -1;
    for(struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if(fd == -1) {
            continue;
        }
        if(connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if(fd == -1) {
        fprintf(stderr, "no se pudo conectar a %s:%s: %s\n", addr, port, strerror(errno));
    }
    return fd;
}

/** lee una línea del servidor y le saca el \r\n. Devuelve 0 o -1 si se cortó */
static int
read_line(FILE *in, char *line, size_t size) {
    if(fgets(line, (int) size, in) == NULL) {
        fprintf(stderr, "el servidor cerró la conexión\n");
        return -1;
    }
    line[strcspn(line, "\r\n")] = '\0';
    return 0;
}

int
main(int argc, char **argv) {
    const char *addr = DEFAULT_ADDR;
    const char *port = DEFAULT_PORT;
    char       *cred = NULL;

    int c;
    while((c = getopt(argc, argv, "hL:P:u:v")) != -1) {
        switch(c) {
            case 'h': usage(argv[0]); return 0;
            case 'v': version();      return 0;
            case 'L': addr = optarg;  break;
            case 'P': port = optarg;  break;
            case 'u': cred = optarg;  break;
            default:  usage(argv[0]); return 1;
        }
    }
    if(cred == NULL || optind >= argc) {
        usage(argv[0]);
        return 1;
    }
    char *colon = strchr(cred, ':');
    if(colon == NULL) {
        fprintf(stderr, "-u tiene que ser <user>:<pass>\n");
        return 1;
    }
    *colon = '\0';
    const char *user = cred;
    const char *pass = colon + 1;

    const int fd = connect_to(addr, port);
    if(fd == -1) {
        return 1;
    }
    FILE *in = fdopen(fd, "r");
    if(in == NULL) {
        close(fd);
        return 1;
    }

    char line[LINE_MAX_LEN];
    int  ret = 1;

    // 1. saludo del servidor
    if(read_line(in, line, sizeof(line)) == -1 || strncmp(line, "+OK", 3) != 0) {
        fprintf(stderr, "saludo inesperado: %s\n", line);
        goto finally;
    }

    // 2. autenticación
    dprintf(fd, "AUTH %s %s\r\n", user, pass);
    if(read_line(in, line, sizeof(line)) == -1) {
        goto finally;
    }
    if(strncmp(line, "+OK", 3) != 0) {
        fprintf(stderr, "%s\n", line);
        goto finally;
    }

    // 3. el comando: las palabras que quedaron en argv, separadas por espacio
    for(int i = optind; i < argc; i++) {
        dprintf(fd, "%s%s", argv[i], (i + 1 < argc) ? " " : "\r\n");
    }
    if(read_line(in, line, sizeof(line)) == -1) {
        goto finally;
    }
    printf("%s\n", line);
    ret = (strncmp(line, "+OK", 3) == 0) ? 0 : 1;

    // USERS responde varias líneas, terminadas por una que tiene solo "."
    if(ret == 0 && strcasecmp(argv[optind], "users") == 0) {
        while(read_line(in, line, sizeof(line)) == 0 && strcmp(line, ".") != 0) {
            printf("%s\n", line);
        }
    }

    // 4. despedida
    dprintf(fd, "QUIT\r\n");
    read_line(in, line, sizeof(line));

finally:
    fclose(in);                       // cierra también el fd
    return ret;
}
