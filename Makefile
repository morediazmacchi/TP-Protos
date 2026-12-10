CC      ?= gcc
CFLAGS  := -std=c11 -pedantic -Wall -Wextra -O2 -D_POSIX_C_SOURCE=200809L -pthread
LDFLAGS := -pthread

SRC_DIR := src
OBJ_DIR := obj
BIN_DIR := bin

# Código de la cátedra (parches). Se compila una vez y lo usan servidor y tests.
LIB_SRCS := buffer.c netutils.c parser.c parser_utils.c selector.c stm.c
LIB_OBJS := $(LIB_SRCS:%.c=$(OBJ_DIR)/%.o)

# Servidor: lo nuestro + la librería de la cátedra
SERVER_SRCS := main.c args.c socks5nio.c hello.c auth.c users.c request.c metrics.c mgmt.c
SERVER_OBJS := $(SERVER_SRCS:%.c=$(OBJ_DIR)/%.o)
SERVER      := $(BIN_DIR)/socks5d

# Cliente de management
CLIENT      := $(BIN_DIR)/client

# Tests unitarios con la librería check
CHECK_LIBS := $(shell pkg-config --libs check 2>/dev/null)
TESTS      := buffer_test netutils_test parser_test parser_utils_test selector_test stm_test hello_test auth_test users_test request_test
TEST_BINS  := $(TESTS:%=$(BIN_DIR)/%)

.PHONY: all test clean

all: $(SERVER) $(CLIENT)

$(SERVER): $(SERVER_OBJS) $(LIB_OBJS) | $(BIN_DIR)
	$(CC) $^ -o $@ $(LDFLAGS)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# buffer_test y selector_test hacen #include del .c, así que no se linkean con su .o
$(BIN_DIR)/buffer_test: $(SRC_DIR)/buffer_test.c | $(BIN_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/selector_test: $(SRC_DIR)/selector_test.c | $(BIN_DIR)
	$(CC) $(CFLAGS) $< -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/netutils_test: $(SRC_DIR)/netutils_test.c $(OBJ_DIR)/netutils.o $(OBJ_DIR)/buffer.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/parser_test: $(SRC_DIR)/parser_test.c $(OBJ_DIR)/parser.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/parser_utils_test: $(SRC_DIR)/parser_utils_test.c $(OBJ_DIR)/parser_utils.o $(OBJ_DIR)/parser.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/stm_test: $(SRC_DIR)/stm_test.c $(OBJ_DIR)/stm.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/hello_test: $(SRC_DIR)/hello_test.c $(OBJ_DIR)/hello.o $(OBJ_DIR)/buffer.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/auth_test: $(SRC_DIR)/auth_test.c $(OBJ_DIR)/auth.o $(OBJ_DIR)/buffer.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/users_test: $(SRC_DIR)/users_test.c $(OBJ_DIR)/users.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(BIN_DIR)/request_test: $(SRC_DIR)/request_test.c $(OBJ_DIR)/request.o $(OBJ_DIR)/buffer.o | $(BIN_DIR)
	$(CC) $(CFLAGS) $^ -o $@ $(CHECK_LIBS) $(LDFLAGS)

$(CLIENT): $(OBJ_DIR)/client.o | $(BIN_DIR)
	$(CC) $^ -o $@ $(LDFLAGS)

test: $(TEST_BINS)
	@for t in $(TEST_BINS); do echo "== $$t"; ./$$t || exit 1; done

$(OBJ_DIR) $(BIN_DIR):
	mkdir -p $@

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR)
