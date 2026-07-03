#ifndef _PROFILE_H
#define _PROFILE_H

#include "myids.h"
#include "event.h"

#include <linux/hashtable.h>
#include <linux/types.h>

struct event_record
{
    u8 type;
    unsigned long timestamp;
};

struct process_profile
{
    /* ---------------- Identity ---------------- */

    /* Profile is keyed by UID */
    kuid_t uid;

    /* Most recent process information (for alerts only) */
    pid_t pid;
    pid_t parent_pid;

    /* ---------------- Risk ---------------- */

    unsigned long risk_score;
    unsigned int risk_percent;

    /* ---------------- Event Counters ---------------- */

    unsigned int exec_count;
    unsigned int ptrace_count;
    unsigned int credential_access_count;
    unsigned int suspicious_exec_count;

    /* ---------------- Burst Detection ---------------- */

    unsigned int tmp_exec_burst_count;
    unsigned long first_tmp_exec_burst;

    unsigned int credential_burst_count;
    unsigned long first_credential_access;

    /* ---------------- Correlation Timestamps ---------------- */

    unsigned long last_tmp_exec;
    unsigned long last_credential_access;
    unsigned long last_ptrace;

    /* ---------------- Profile Lifetime ---------------- */

    unsigned long first_seen;
    unsigned long last_activity;
    unsigned long last_decay;

    /* ---------------- Event History ---------------- */

    struct event_record history[EVENT_HISTORY_SIZE];
    u8 history_index;

    /* ---------------- Detection Flags ---------------- */

    bool rule_exec_cred_fired;

    bool dropper_activity_fired;
    bool credential_enumeration_fired;
    bool multi_stage_attack_fired;

    /* Prevent replaying old alerts */
    bool alert_pending;

    /* ---------------- Alert Information ---------------- */

    char classification[64];
    char reason[128];

    /* ---------------- Hash Table ---------------- */

    struct hlist_node node;
};

/* ---------------- Profile Manager API ---------------- */

struct process_profile *find_profile_uid(kuid_t uid);

struct process_profile *create_profile_uid(kuid_t uid);

void delete_profile_uid(kuid_t uid);

void update_profile_event(
        struct process_profile *profile,
        struct myids_event *event);

void profile_manager_init(void);

void profile_manager_cleanup(void);

#endif