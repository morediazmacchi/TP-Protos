#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "users.h"

/** antes de cada test la tabla arranca vacía */
static void
setup(void) {
    users_clear();
}

START_TEST (test_users_add_y_check) {
    ck_assert_int_eq(USERS_OK, users_add("juan", "1234"));
    ck_assert_uint_eq(1, users_count());

    ck_assert( users_check("juan", "1234"));
    ck_assert(!users_check("juan", "12345"));   // contraseña mal
    ck_assert(!users_check("pedro", "1234"));   // usuario que no existe
    ck_assert(!users_check("JUAN", "1234"));    // distingue mayúsculas
}
END_TEST

START_TEST (test_users_repetido) {
    ck_assert_int_eq(USERS_OK,     users_add("juan", "1234"));
    ck_assert_int_eq(USERS_EXISTS, users_add("juan", "otra"));
    // no se pisó la contraseña original
    ck_assert(users_check("juan", "1234"));
    ck_assert_uint_eq(1, users_count());
}
END_TEST

START_TEST (test_users_del) {
    users_add("juan", "1234");
    ck_assert_int_eq(USERS_OK, users_del("juan"));
    ck_assert(!users_check("juan", "1234"));
    ck_assert_uint_eq(0, users_count());
    ck_assert_int_eq(USERS_NOT_FOUND, users_del("juan"));

    // el lugar liberado se puede reusar
    ck_assert_int_eq(USERS_OK, users_add("juan", "nueva"));
    ck_assert(users_check("juan", "nueva"));
}
END_TEST

START_TEST (test_users_invalidos) {
    char largo[USERS_MAX_LEN + 2];
    memset(largo, 'a', sizeof(largo) - 1);
    largo[sizeof(largo) - 1] = '\0';          // 256 caracteres: uno de más

    ck_assert_int_eq(USERS_INVALID, users_add("", "1234"));
    ck_assert_int_eq(USERS_INVALID, users_add(NULL, "1234"));
    ck_assert_int_eq(USERS_INVALID, users_add(largo, "1234"));
    ck_assert_int_eq(USERS_INVALID, users_add("juan", largo));
    ck_assert_int_eq(USERS_OK,      users_add("juan", ""));   // contraseña vacía vale
    ck_assert(users_check("juan", ""));
}
END_TEST

START_TEST (test_users_lleno) {
    char name[16];
    for(int i = 0; i < USERS_MAX; i++) {
        snprintf(name, sizeof(name), "u%d", i);
        ck_assert_int_eq(USERS_OK, users_add(name, "x"));
    }
    ck_assert_uint_eq(USERS_MAX, users_count());
    ck_assert_int_eq(USERS_FULL, users_add("uno_mas", "x"));
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("users");
    TCase *tc = tcase_create("users");

    tcase_add_checked_fixture(tc, setup, NULL);
    tcase_add_test(tc, test_users_add_y_check);
    tcase_add_test(tc, test_users_repetido);
    tcase_add_test(tc, test_users_del);
    tcase_add_test(tc, test_users_invalidos);
    tcase_add_test(tc, test_users_lleno);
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
