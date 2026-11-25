#include <stdlib.h>
#include <check.h>

#include "tests.h"
#include "hello.h"

/** callback de prueba: se queda con el último método ofrecido que sea USERPASS */
static void
on_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *selected = p->data;
    if(method == SOCKS_HELLO_USERPASS) {
        *selected = method;
    }
}

static void
setup_parser(struct hello_parser *p, uint8_t *selected) {
    *selected = SOCKS_HELLO_NO_ACCEPTABLE_METHODS;
    p->data = selected;
    p->on_authentication_method = on_method;
    hello_parser_init(p);
}

START_TEST (test_hello_normal) {
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    uint8_t data[] = { 0x05, 0x02, 0x00, 0x02 };
    buffer b; buffer_init(&b, N(data), data);
    buffer_write_adv(&b, N(data));

    bool errored = false;
    enum hello_state st = hello_consume(&b, &p, &errored);

    ck_assert_uint_eq(HELLO_DONE, st);
    ck_assert(!errored);
    ck_assert_uint_eq(SOCKS_HELLO_USERPASS, selected);
}
END_TEST

START_TEST (test_hello_byte_a_byte) {
    // el mismo mensaje pero llegando de a 1 byte, como en lecturas parciales
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    const uint8_t msg[] = { 0x05, 0x02, 0x00, 0x02 };
    uint8_t data[16];
    buffer b; buffer_init(&b, N(data), data);

    bool errored = false;
    enum hello_state st = HELLO_VERSION;
    for(unsigned i = 0; i < N(msg); i++) {
        ck_assert(!hello_is_done(st, &errored));
        // simulamos un recv() que trae 1 solo byte, igual que en socks5nio.c
        size_t n;
        uint8_t *ptr = buffer_write_ptr(&b, &n);
        ptr[0] = msg[i];
        buffer_write_adv(&b, 1);
        st = hello_consume(&b, &p, &errored);
    }
    ck_assert_uint_eq(HELLO_DONE, st);
    ck_assert(!errored);
    ck_assert_uint_eq(SOCKS_HELLO_USERPASS, selected);
}
END_TEST

START_TEST (test_hello_sin_userpass) {
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    uint8_t data[] = { 0x05, 0x01, 0x00 };
    buffer b; buffer_init(&b, N(data), data);
    buffer_write_adv(&b, N(data));

    bool errored = false;
    ck_assert_uint_eq(HELLO_DONE, hello_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(SOCKS_HELLO_NO_ACCEPTABLE_METHODS, selected);
}
END_TEST

START_TEST (test_hello_cero_metodos) {
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    uint8_t data[] = { 0x05, 0x00 };
    buffer b; buffer_init(&b, N(data), data);
    buffer_write_adv(&b, N(data));

    bool errored = false;
    ck_assert_uint_eq(HELLO_DONE, hello_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(SOCKS_HELLO_NO_ACCEPTABLE_METHODS, selected);
}
END_TEST

START_TEST (test_hello_version_invalida) {
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    uint8_t data[] = { 0x04, 0x01, 0x00 };
    buffer b; buffer_init(&b, N(data), data);
    buffer_write_adv(&b, N(data));

    bool errored = false;
    ck_assert_uint_eq(HELLO_ERROR_UNSUPPORTED_VERSION, hello_consume(&b, &p, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_hello_deja_bytes_siguientes) {
    // saludo + primer byte del AUTH en el mismo recv: el 0x01 tiene que quedar
    struct hello_parser p;
    uint8_t selected;
    setup_parser(&p, &selected);

    uint8_t data[] = { 0x05, 0x01, 0x02, 0x01 };
    buffer b; buffer_init(&b, N(data), data);
    buffer_write_adv(&b, N(data));

    bool errored = false;
    ck_assert_uint_eq(HELLO_DONE, hello_consume(&b, &p, &errored));
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(0x01, buffer_read(&b));
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST (test_hello_marshall) {
    uint8_t data[2];
    buffer b; buffer_init(&b, N(data), data);

    ck_assert_int_eq(2, hello_marshall(&b, SOCKS_HELLO_USERPASS));
    ck_assert_uint_eq(0x05, buffer_read(&b));
    ck_assert_uint_eq(0x02, buffer_read(&b));

    uint8_t chico[1];
    buffer c; buffer_init(&c, N(chico), chico);
    ck_assert_int_eq(-1, hello_marshall(&c, SOCKS_HELLO_USERPASS));
}
END_TEST

Suite *
suite(void) {
    Suite *s   = suite_create("hello");
    TCase *tc  = tcase_create("hello");

    tcase_add_test(tc, test_hello_normal);
    tcase_add_test(tc, test_hello_byte_a_byte);
    tcase_add_test(tc, test_hello_sin_userpass);
    tcase_add_test(tc, test_hello_cero_metodos);
    tcase_add_test(tc, test_hello_version_invalida);
    tcase_add_test(tc, test_hello_deja_bytes_siguientes);
    tcase_add_test(tc, test_hello_marshall);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    SRunner *sr  = srunner_create(suite());
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
