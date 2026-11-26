#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "tests.h"
#include "auth.h"

/** arma un buffer que "ya recibió" todos los bytes de data */
static void
full_buffer(buffer *b, uint8_t *data, size_t n) {
    buffer_init(b, n, data);
    buffer_write_adv(b, n);
}

START_TEST (test_auth_normal) {
    // VER=1, ULEN=4 "juan", PLEN=4 "1234"
    uint8_t data[] = { 0x01, 0x04, 'j', 'u', 'a', 'n', 0x04, '1', '2', '3', '4' };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_DONE, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_str_eq("juan", p.username);
    ck_assert_str_eq("1234", p.password);
}
END_TEST

START_TEST (test_auth_byte_a_byte) {
    const uint8_t msg[] = { 0x01, 0x02, 'a', 'b', 0x03, 'x', 'y', 'z' };
    uint8_t data[32];
    buffer b; buffer_init(&b, N(data), data);

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;
    enum auth_state st = AUTH_VERSION_ST;

    for(unsigned i = 0; i < N(msg); i++) {
        ck_assert(!auth_is_done(st, &errored));
        // un recv() que trae un solo byte
        size_t n;
        uint8_t *ptr = buffer_write_ptr(&b, &n);
        ptr[0] = msg[i];
        buffer_write_adv(&b, 1);
        st = auth_consume(&b, &p, &errored);
    }
    ck_assert_uint_eq(AUTH_DONE, st);
    ck_assert(!errored);
    ck_assert_str_eq("ab",  p.username);
    ck_assert_str_eq("xyz", p.password);
}
END_TEST

START_TEST (test_auth_version_invalida) {
    // un cliente que manda 0x05 (versión SOCKS) en vez de 0x01
    uint8_t data[] = { 0x05, 0x01, 'a', 0x01, 'b' };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_ERROR_UNSUPPORTED_VERSION, auth_consume(&b, &p, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_password_vacia) {
    uint8_t data[] = { 0x01, 0x01, 'a', 0x00 };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_DONE, auth_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_str_eq("a", p.username);
    ck_assert_str_eq("",  p.password);
}
END_TEST

START_TEST (test_auth_usuario_vacio) {
    uint8_t data[] = { 0x01, 0x00, 0x01, 'x' };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_DONE, auth_consume(&b, &p, &errored));
    ck_assert_str_eq("",  p.username);
    ck_assert_str_eq("x", p.password);
}
END_TEST

START_TEST (test_auth_largo_maximo) {
    // usuario y contraseña de 255 bytes: el máximo que permite el protocolo
    uint8_t data[1 + 1 + 255 + 1 + 255];
    size_t i = 0;
    data[i++] = 0x01;
    data[i++] = 255;
    memset(data + i, 'u', 255); i += 255;
    data[i++] = 255;
    memset(data + i, 'p', 255); i += 255;

    buffer b; full_buffer(&b, data, N(data));
    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_DONE, auth_consume(&b, &p, &errored));
    ck_assert_uint_eq(255, strlen(p.username));
    ck_assert_uint_eq(255, strlen(p.password));
}
END_TEST

START_TEST (test_auth_deja_bytes_siguientes) {
    // auth + el primer byte del REQUEST (0x05): tiene que quedar en el buffer
    uint8_t data[] = { 0x01, 0x01, 'a', 0x01, 'b', 0x05 };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(AUTH_DONE, auth_consume(&b, &p, &errored));
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(0x05, buffer_read(&b));
}
END_TEST

START_TEST (test_auth_close_borra) {
    uint8_t data[] = { 0x01, 0x01, 'a', 0x01, 'b' };
    buffer b; full_buffer(&b, data, N(data));

    struct auth_parser p; auth_parser_init(&p);
    bool errored = false;
    auth_consume(&b, &p, &errored);

    auth_parser_close(&p);
    ck_assert_str_eq("", p.username);
    ck_assert_str_eq("", p.password);
}
END_TEST

START_TEST (test_auth_marshall) {
    uint8_t data[2];
    buffer b; buffer_init(&b, N(data), data);

    ck_assert_int_eq(2, auth_marshall(&b, AUTH_STATUS_FAILURE));
    ck_assert_uint_eq(0x01, buffer_read(&b));
    ck_assert_uint_eq(0x01, buffer_read(&b));

    uint8_t chico[1];
    buffer c; buffer_init(&c, N(chico), chico);
    ck_assert_int_eq(-1, auth_marshall(&c, AUTH_STATUS_SUCCESS));
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("auth");
    TCase *tc = tcase_create("auth");

    tcase_add_test(tc, test_auth_normal);
    tcase_add_test(tc, test_auth_byte_a_byte);
    tcase_add_test(tc, test_auth_version_invalida);
    tcase_add_test(tc, test_auth_password_vacia);
    tcase_add_test(tc, test_auth_usuario_vacio);
    tcase_add_test(tc, test_auth_largo_maximo);
    tcase_add_test(tc, test_auth_deja_bytes_siguientes);
    tcase_add_test(tc, test_auth_close_borra);
    tcase_add_test(tc, test_auth_marshall);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    SRunner *sr = srunner_create(suite());
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
