#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <locale.h>
#include "telemetry.h"

int main(void) {
    float que[MAX_SAMPLES], tls[MAX_SAMPLES], dns[MAX_SAMPLES];
    float q_que[MAX_SAMPLES], q_tls[MAX_SAMPLES], q_dns[MAX_SAMPLES];
    int rc_que[MAX_SAMPLES], rc_tls[MAX_SAMPLES], rc_dns[MAX_SAMPLES];
    int st_que[MAX_SAMPLES], st_tls[MAX_SAMPLES], st_dns[MAX_SAMPLES];
    Incident inc_log[MAX_SAMPLES];
    int n, step_k, loaded, computed, inc_total, math_errors, alerts_total;
    int cmd, entered_n;
    float threshold_l;

    system("chcp 1251 > nul");
    setlocale(LC_CTYPE, "RUS");

    n = 0;
    step_k = INIT_STEP_K;
    threshold_l = INIT_THRESHOLD_L;
    loaded = 0;
    computed = 0;
    inc_total = 0;
    math_errors = 0;
    alerts_total = 0;
    cmd = CMD_INVALID;
    entered_n = 0;
    printf("Мониторинг облачной инфраструктуры (Вариант 30, КТ1).\n");
    printf("Расчёт относительного изменения Q для QUE, TLS, DNS и регистрация инцидентов.\n\n");
    do {
        printf("Состояние: n = %d, k = %d, L = %.2f\n", n, step_k, threshold_l);
        printf("1 - Загрузить контрольный набор варианта 30 (5 отсчётов)\n");
        printf("2 - Ввести ряды вручную по отсчётам\n");
        printf("3 - Задать параметры k и L\n");
        printf("4 - Запустить расчёт и контроль\n");
        printf("5 - Вывести журнал инцидентов\n");
        printf("0 - Выход\n");
        printf("Выбор: ");
        if (scanf("%d", &cmd) != 1) {
            clear_stdin();
            cmd = CMD_INVALID;
        }

        switch (cmd) {
        case CMD_LOAD_PRESET:
            n = fill_preset_v30(que, tls, dns);
            loaded = 1;
            computed = 0;
            printf("\nЗагружен набор варианта 30 (%d отсчётов).\n", n);
            show_raw_series(que, tls, dns, n);
            break;

        case CMD_ENTER_SERIES:
            entered_n = read_manual_series(que, tls, dns, MAX_SAMPLES);
            if (entered_n > 0) {
                n = entered_n;
                loaded = 1;
                computed = 0;
                printf("\nПринято отсчётов: %d.\n", n);
                show_raw_series(que, tls, dns, n);
            }
            break;

        case CMD_SET_PARAMS:
            if (configure_params(&step_k, &threshold_l, loaded, n)) {
                computed = 0;
            }
            break;

        case CMD_RUN_CHECK:
            if (!loaded) {
                printf("\nСначала загрузите данные (пункт 1 или 2).\n\n");
                break;
            }
            math_errors = 0;
            math_errors += compute_node_q(que, q_que, rc_que, n, step_k);
            math_errors += compute_node_q(tls, q_tls, rc_tls, n, step_k);
            math_errors += compute_node_q(dns, q_dns, rc_dns, n, step_k);

            alerts_total = 0;
            alerts_total += eval_node_series(q_que, rc_que, st_que, n, threshold_l);
            alerts_total += eval_node_series(q_tls, rc_tls, st_tls, n, threshold_l);
            alerts_total += eval_node_series(q_dns, rc_dns, st_dns, n, threshold_l);

            inc_total = detect_incidents(st_que, st_tls, st_dns,
                q_que, q_tls, q_dns,
                n, inc_log);
            computed = 1;

            printf("\nОтчёт (n = %d, k = %d, L = %.2f):\n", n, step_k, threshold_l);
            show_node_table("QUE", que, q_que, rc_que, st_que, n);
            show_node_table("TLS", tls, q_tls, rc_tls, st_tls, n);
            show_node_table("DNS", dns, q_dns, rc_dns, st_dns, n);
            printf("\nОшибок расчёта: %d, тревог по узлам: %d\n", math_errors, alerts_total);
            show_incident_log(inc_log, inc_total);
            printf("\n");
            break;

        case CMD_SHOW_LOG:
            if (!loaded) {
                printf("\nДанные ещё не загружены.\n\n");
                break;
            }
            if (!computed) {
                printf("\nСначала выполните пункт 4.\n\n");
                break;
            }
            printf("\n");
            show_incident_log(inc_log, inc_total);
            printf("\n");
            break;

        case CMD_EXIT:
            printf("Работа завершена.\n");
            break;

        default:
            printf("\nНеизвестная команда.\n\n");
            break;
        }
    } while (cmd != CMD_EXIT);
    return 0;
}