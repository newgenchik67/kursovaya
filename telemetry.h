#ifndef TELEMETRY_H
#define TELEMETRY_H

#define MAX_SAMPLES 100
#define PRESET_SAMPLES 5
#define INIT_STEP_K 3
#define INIT_THRESHOLD_L 1.5f
#define MIN_DENOM_EPS 1e-6f
#define REQUIRED_FIELDS 3

#define RC_OK 0
#define RC_NO_HISTORY 1
#define RC_ZERO_BASE 2
#define RC_BAD_VALUE 3

#define NODE_OK 0
#define NODE_ALARM 1
#define NODE_ANOMALY 2
#define NODE_FAULT -1

#define INC_KIND_ANY_ALERT 1

#define CMD_LOAD_PRESET 1
#define CMD_ENTER_SERIES 2
#define CMD_SET_PARAMS 3
#define CMD_RUN_CHECK 4
#define CMD_SHOW_LOG 5
#define CMD_EXIT 0
#define CMD_INVALID -1

typedef struct {
    int time;
    int type;
    float value;
} Incident;

void clear_stdin(void);
int fill_preset_v30(float que[], float tls[], float dns[]);
int read_manual_series(float que[], float tls[], float dns[], int limit_n);
int configure_params(int* step_k, float* threshold_l, int loaded, int n);

float compute_rel_change(float curr_val, float prev_val, int* rc);
int compute_node_q(const float series[], float q_out[], int rc_out[], int len, int step_k);

int eval_node_state(float q_val, float threshold, int rc);
int eval_node_series(const float q_arr[], const int rc_arr[], int states[], int len, float threshold);
int detect_incidents(const int st_que[], const int st_tls[], const int st_dns[],
    const float q_que[], const float q_tls[], const float q_dns[],
    int len, Incident log[]);

void show_raw_series(const float que[], const float tls[], const float dns[], int len);
void show_node_table(const char* label, const float x[], const float q[],
    const int rc[], const int states[], int len);
void show_incident_log(const Incident log[], int count);

#endif