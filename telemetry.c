#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <math.h>
#include "telemetry.h"

void clear_stdin(void) {
    int drain;
    while ((drain = getchar()) != '\n' && drain != EOF) {
    }
}
int fill_preset_v30(float que[], float tls[], float dns[]) {
    const float base_que[PRESET_SAMPLES] = { 45.5f, 46.0f, 46.5f, 49.3f, 52.9f };
    const float base_tls[PRESET_SAMPLES] = { 55.6f, 53.6f, 57.0f, 55.0f, 53.0f };
    const float base_dns[PRESET_SAMPLES] = { 33.9f, 33.1f, 32.4f, 31.6f, 30.9f };
    int i;

    for (i = 0; i < PRESET_SAMPLES; i++) {
        que[i] = base_que[i];
        tls[i] = base_tls[i];
        dns[i] = base_dns[i];
    }
    return PRESET_SAMPLES;
}
int read_manual_series(float que[], float tls[], float dns[], int limit_n) {
    int count, i;
    float v_que, v_tls, v_dns;
    printf("\nЧисло отсчётов (1..%d): ", limit_n);
    if (scanf("%d", &count) != 1 || count < 1 || count > limit_n) {
        clear_stdin();
        printf("Ошибка: некорректное количество отсчётов.\n\n");
        return 0;
    }
    i = 0;
    while (i < count) {
        printf("Отсчёт %d (QUE TLS DNS): ", i + 1);
        if (scanf("%f %f %f", &v_que, &v_tls, &v_dns) != REQUIRED_FIELDS) {
            clear_stdin();
            printf("Неверный формат, повторите ввод для отсчёта %d.\n", i + 1);
        }
        else {
            que[i] = v_que;
            tls[i] = v_tls;
            dns[i] = v_dns;
            i++;
        }
    }
    return count;
}
int configure_params(int* step_k, float* threshold_l, int loaded, int n) {
    int next_k;
    float next_l;

    if (step_k == NULL || threshold_l == NULL) {
        return 0;
    }
    printf("\nТекущие параметры: k = %d, L = %.2f\n", *step_k, *threshold_l);
    printf("Новый шаг k (1..%d): ", MAX_SAMPLES - 1);
    if (scanf("%d", &next_k) != 1 || next_k < 1 || next_k >= MAX_SAMPLES) {
        clear_stdin();
        printf("Ошибка: k должно быть целым в диапазоне [1; %d].\n\n", MAX_SAMPLES - 1);
        return 0;
    }
    printf("Новый порог L (> 0): ");
    if (scanf("%f", &next_l) != 1 || !isfinite(next_l) || next_l <= 0.0f) {
        clear_stdin();
        printf("Ошибка: L должно быть конечным положительным числом.\n\n");
        return 0;
    }
    *step_k = next_k;
    *threshold_l = next_l;
    printf("Параметры сохранены: k = %d, L = %.2f\n", *step_k, *threshold_l);
    if (loaded && *step_k >= n) {
        printf("Внимание: шаг k (%d) не меньше длины ряда n (%d), история недоступна.\n", *step_k, n);
    }
    printf("\n");
    return 1;
}
float compute_rel_change(float curr_val, float prev_val, int* rc) {
    float ratio;
    if (rc == NULL) {
        return 0.0f;
    }
    if (!isfinite(curr_val) || !isfinite(prev_val)) {
        *rc = RC_BAD_VALUE;
        return 0.0f;
    }
    if (fabsf(prev_val) < MIN_DENOM_EPS) {
        *rc = RC_ZERO_BASE;
        return 0.0f;
    }
    ratio = (curr_val - prev_val) / prev_val;
    if (!isfinite(ratio)) {
        *rc = RC_BAD_VALUE;
        return 0.0f;
    }
    *rc = RC_OK;
    return ratio;
}
int compute_node_q(const float series[], float q_out[], int rc_out[], int len, int step_k) {
    int i, err_cnt;
    err_cnt = 0;
    for (i = 0; i < len; i++) {
        if (i < step_k) {
            rc_out[i] = RC_NO_HISTORY;
            q_out[i] = 0.0f;
        }
        else {
            q_out[i] = compute_rel_change(series[i], series[i - step_k], &rc_out[i]);
            if (rc_out[i] == RC_ZERO_BASE || rc_out[i] == RC_BAD_VALUE) {
                err_cnt++;
            }
        }
    }
    return err_cnt;
}
int eval_node_state(float q_val, float threshold, int rc) {
    if (rc == RC_NO_HISTORY) {
        return NODE_OK;
    }
    if (rc != RC_OK) {
        return NODE_FAULT;
    }
    if (fabsf(q_val) > threshold) {
        return NODE_ALARM;
    }
    return NODE_OK;
}
int eval_node_series(const float q_arr[], const int rc_arr[], int states[], int len, float threshold) {
    int i, alert_cnt;
    alert_cnt = 0;
    for (i = 0; i < len; i++) {
        states[i] = eval_node_state(q_arr[i], threshold, rc_arr[i]);
        if (states[i] == NODE_ALARM || states[i] == NODE_ANOMALY) {
            alert_cnt++;
        }
    }
    return alert_cnt;
}
int detect_incidents(const int st_que[], const int st_tls[], const int st_dns[],
    const float q_que[], const float q_tls[], const float q_dns[],
    int len, Incident log[]) {
    int i, total, hit_que, hit_tls, hit_dns;
    float peak_q;
    total = 0;
    for (i = 0; i < len; i++) {
        hit_que = (st_que[i] == NODE_ALARM || st_que[i] == NODE_ANOMALY);
        hit_tls = (st_tls[i] == NODE_ALARM || st_tls[i] == NODE_ANOMALY);
        hit_dns = (st_dns[i] == NODE_ALARM || st_dns[i] == NODE_ANOMALY);
        if (hit_que || hit_tls || hit_dns) {
            peak_q = 0.0f;
            if (hit_que && fabsf(q_que[i]) > fabsf(peak_q)) {
                peak_q = q_que[i];
            }
            if (hit_tls && fabsf(q_tls[i]) > fabsf(peak_q)) {
                peak_q = q_tls[i];
            }
            if (hit_dns && fabsf(q_dns[i]) > fabsf(peak_q)) {
                peak_q = q_dns[i];
            }
            log[total].time = i + 1;
            log[total].type = INC_KIND_ANY_ALERT;
            log[total].value = peak_q;
            total++;
        }
    }
    return total;
}
void show_raw_series(const float que[], const float tls[], const float dns[], int len) {
    int i;
    printf("\nВходная телеметрия:\n");
    printf("%-7s %-10s %-10s %-10s\n", "Шаг", "QUE", "TLS", "DNS");
    for (i = 0; i < len; i++) {
        printf("%-7d %-10.2f %-10.2f %-10.2f\n", i + 1, que[i], tls[i], dns[i]);
    }
    printf("\n");
}
void show_node_table(const char* label, const float x[], const float q[],
    const int rc[], const int states[], int len) {
    int i;
    printf("\nУзел %s:\n", label);
    printf("%-7s %-10s %-14s %-12s\n", "Шаг", "Значение", "Q (отн.)", "Статус");
    for (i = 0; i < len; i++) {
        printf("%-7d %-10.2f ", i + 1, x[i]);
        if (rc[i] == RC_NO_HISTORY) {
            printf("%-14s ", "--- (i < k)");
        }
        else if (rc[i] == RC_ZERO_BASE) {
            printf("%-14s ", "ОШИБКА (/0)");
        }
        else if (rc[i] == RC_BAD_VALUE) {
            printf("%-14s ", "ОШИБКА (NaN)");
        }
        else {
            printf("%-+14.4f ", q[i]);
        }
        if (states[i] == NODE_ALARM) {
            printf("ТРЕВОГА\n");
        }
        else if (states[i] == NODE_ANOMALY) {
            printf("АНОМАЛИЯ\n");
        }
        else if (states[i] == NODE_FAULT) {
            printf("ОШИБКА\n");
        }
        else {
            printf("НОРМА\n");
        }
    }
}
void show_incident_log(const Incident log[], int count) {
    int i;

    printf("Журнал инцидентов (правило: хотя бы один узел в ТРЕВОГА/АНОМАЛИЯ):\n");
    if (count == 0) {
        printf("Инцидентов не зафиксировано.\n");
    }
    else {
        for (i = 0; i < count; i++) {
            printf("  Шаг %d: тип %d, пиковое Q = %+.4f\n",
                log[i].time, log[i].type, log[i].value);
        }
    }
}