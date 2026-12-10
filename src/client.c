/**
 * client.c -- cliente del protocolo de management de socks5d.
 *   client [-L addr] [-P port] -u user:pass <comando> [args...]
 * Manda un comando, imprime la respuesta y cierra (sockets bloqueantes).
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
        "   -u <user>:<pass> Credenciales de administrador (las de -a del servidor).\n"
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

static const struct {
    const char *name;
    int         args;
} commands[] = {
    { "stats",   0 },
    { "users",   0 },
    { "adduser", 2 },
    { "deluser", 1 },
};

static int
find_command(const char *name, const int args) {
    for(size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        if(strcasecmp(name, commands[i].name) == 0) {
            return commands[i].args == args ? (int) i : -2;
        }
    }
    return -1;
}

static void
print_error(const char *line) {
    static const struct {
        const char *server;
        const char *human;
    } errors[] = {
        { "invalid credentials",      "usuario o contraseña de administrador incorrectos" },
        { "user already exists",      "el usuario ya existe" },
        { "user table is full",       "no hay lugar para más usuarios" },
        { "invalid user or password", "usuario o contraseña inválidos" },
        { "no such user",             "el usuario no existe" },
    };
    const char *msg = (strncmp(line, "-ERR ", 5) == 0) ? line + 5 : line;
    for(size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        if(strcmp(msg, errors[i].server) == 0) {
            msg = errors[i].human;
            break;
        }
    }
    fprintf(stderr, "Error: %s\n", msg);
}

static void
human_bytes(const unsigned long bytes, char *out, const size_t len) {
    static const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    double value = (double) bytes;
    size_t u     = 0;
    while(value >= 1024 && u < 4) {
        value /= 1024;
        u++;
    }
    if(u == 0) {
        snprintf(out, len, "%lu B", bytes);
    } else {
        snprintf(out, len, "%.2f %s", value, units[u]);
    }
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

static int
print_stats(const char *line) {
    unsigned long historic, concurrent, bytes, users;
    if(4 != sscanf(line, "+OK historic=%lu concurrent=%lu bytes=%lu users=%lu",
                   &historic, &concurrent, &bytes, &users)) {
        fprintf(stderr, "respuesta inesperada del servidor: %s\n", line);
        return 1;
    }
    char human[32];
    human_bytes(bytes, human, sizeof(human));
    printf("Conexiones históricas:   %lu\n", historic);
    printf("Conexiones concurrentes: %lu\n", concurrent);
    printf("Bytes transferidos:      %lu (%s)\n", bytes, human);
    printf("Usuarios del proxy:      %lu\n", users);
    return 0;
}

static int
print_users(FILE *in, const char *line) {
    size_t n = 0;
    if(1 != sscanf(line, "+OK %zu users", &n)) {
        fprintf(stderr, "respuesta inesperada del servidor: %s\n", line);
        return 1;
    }
    if(n == 0) {
        printf("No hay usuarios del proxy.\n");
    } else {
        printf("Usuarios del proxy (%zu):\n", n);
    }
    char name[LINE_MAX_LEN];
    while(read_line(in, name, sizeof(name)) == 0 && strcmp(name, ".") != 0) {
        printf("  %s\n", name);
    }
    return 0;
}

static int
print_result(FILE *in, const char *line, char **cmd) {
    if(strcasecmp(cmd[0], "stats") == 0) {
        return print_stats(line);
    }
    if(strcasecmp(cmd[0], "users") == 0) {
        return print_users(in, line);
    }
    if(strcasecmp(cmd[0], "adduser") == 0) {
        printf("Usuario %s agregado.\n", cmd[1]);
    } else {
        printf("Usuario %s borrado.\n", cmd[1]);
    }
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
    const int cmd = find_command(argv[optind], argc - optind - 1);
    if(cmd == -1) {
        fprintf(stderr, "comando desconocido: %s\n", argv[optind]);
        usage(argv[0]);
        return 1;
    }
    if(cmd == -2) {
        fprintf(stderr, "cantidad de argumentos incorrecta para %s\n", argv[optind]);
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

    char line[LINE_MAX_LEN] = "";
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
        print_error(line);
        goto finally;
    }

    // 3. el comando: las palabras que quedaron en argv, separadas por espacio
    for(int i = optind; i < argc; i++) {
        dprintf(fd, "%s%s", argv[i], (i + 1 < argc) ? " " : "\r\n");
    }
    if(read_line(in, line, sizeof(line)) == -1) {
        goto finally;
    }
    if(strncmp(line, "+OK", 3) != 0) {
        print_error(line);
    } else {
        ret = print_result(in, line, argv + optind);
    }

    // 4. despedida
    dprintf(fd, "QUIT\r\n");
    read_line(in, line, sizeof(line));

finally:
    fclose(in);                       // cierra también el fd
    return ret;
}
