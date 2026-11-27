#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "tests.h"
#include "request.h"

/** arma un buffer que "ya recibió" todos los bytes de data */
static void
full_buffer(buffer *b, uint8_t *data, size_t n) {
    buffer_init(b, n, data);
    buffer_write_adv(b, n);
}

START_TEST (test_request_ipv4) {
    // VER CMD RSV ATYP(IPv4) 1.2.3.4 puerto 80 (00 50)
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50 };
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(REQUEST_DONE, request_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(REQUEST_CMD_CONNECT, p.cmd);
    ck_assert_uint_eq(REQUEST_ATYP_IPV4,   p.atyp);
    ck_assert_uint_eq(4,  p.dst_addr_len);
    ck_assert_uint_eq(1,  (uint8_t) p.dst_addr[0]);
    ck_assert_uint_eq(4,  (uint8_t) p.dst_addr[3]);
    ck_assert_uint_eq(80, p.dst_port);
}
END_TEST

START_TEST (test_request_fqdn) {
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x03, 11,
                       'e','x','a','m','p','l','e','.','c','o','m',
                       0x00, 0x50 };
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(REQUEST_DONE, request_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(REQUEST_ATYP_FQDN, p.atyp);
    ck_assert_str_eq("example.com", p.dst_addr);
    ck_assert_uint_eq(80, p.dst_port);
}
END_TEST

START_TEST (test_request_ipv6) {
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x04,
                       0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
                       0x1f, 0x90 };   // puerto 8080
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(REQUEST_DONE, request_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(REQUEST_ATYP_IPV6, p.atyp);
    ck_assert_uint_eq(16, p.dst_addr_len);
    ck_assert_uint_eq(8080, p.dst_port);
}
END_TEST

START_TEST (test_request_byte_a_byte) {
    const uint8_t msg[] = { 0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x01, 0xBB }; // 10.0.0.1:443
    uint8_t data[32];
    buffer b; buffer_init(&b, N(data), data);

    struct request_parser p; request_parser_init(&p);
    bool errored = false;
    enum request_state st = REQUEST_VERSION_ST;

    for(unsigned i = 0; i < N(msg); i++) {
        ck_assert(!request_is_done(st, &errored));
        size_t n;
        uint8_t *ptr = buffer_write_ptr(&b, &n);
        ptr[0] = msg[i];
        buffer_write_adv(&b, 1);
        st = request_consume(&b, &p, &errored);
    }
    ck_assert_uint_eq(REQUEST_DONE, st);
    ck_assert(!errored);
    ck_assert_uint_eq(443, p.dst_port);
}
END_TEST

START_TEST (test_request_version_invalida) {
    uint8_t data[] = { 0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50 };
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    request_consume(&b, &p, &errored);
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_atyp_invalido) {
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x02, 1, 2 };   // ATYP 0x02 no existe
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    request_consume(&b, &p, &errored);
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_deja_bytes_siguientes) {
    // request IPv4 completo + un byte extra que no es del request
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50, 0xAA };
    buffer b; full_buffer(&b, data, N(data));

    struct request_parser p; request_parser_init(&p);
    bool errored = false;

    ck_assert_uint_eq(REQUEST_DONE, request_consume(&b, &p, &errored));
    ck_assert(!errored);
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(0xAA, buffer_read(&b));
}
END_TEST

START_TEST (test_request_marshall) {
    uint8_t out[16];
    buffer b; buffer_init(&b, N(out), out);
    ck_assert_int_eq(10, request_marshall(&b, REQUEST_REP_SUCCESS, NULL, 0));
    ck_assert_uint_eq(0x05, buffer_read(&b));   // VER
    ck_assert_uint_eq(0x00, buffer_read(&b));   // REP = success

    uint8_t chico[9];
    buffer c; buffer_init(&c, N(chico), chico);
    ck_assert_int_eq(-1, request_marshall(&c, REQUEST_REP_SUCCESS, NULL, 0));   // no entran 10
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("request");
    TCase *tc = tcase_create("request");

    tcase_add_test(tc, test_request_ipv4);
    tcase_add_test(tc, test_request_fqdn);
    tcase_add_test(tc, test_request_ipv6);
    tcase_add_test(tc, test_request_byte_a_byte);
    tcase_add_test(tc, test_request_version_invalida);
    tcase_add_test(tc, test_request_atyp_invalido);
    tcase_add_test(tc, test_request_deja_bytes_siguientes);
    tcase_add_test(tc, test_request_marshall);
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
