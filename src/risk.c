#include <linux/string.h>
#include <linux/uidgid.h>

#include "risk.h"
#include "profile.h"
#include "event.h"

#define CORRELATION_WINDOW (60 * HZ)

/* ---------------------------------------------------------- */
/* Risk Percentage                                             */
/* ---------------------------------------------------------- */

static unsigned int calculate_risk_percent(unsigned long raw_score)
{
    if (raw_score < 10)
        return 10;

    if (raw_score < 25)
        return 25;

    if (raw_score < 50)
        return 50;

    if (raw_score < 75)
        return 75;

    return 95;
}

/* ---------------------------------------------------------- */

static bool within_window(unsigned long newer,
                          unsigned long older)
{
    if (!newer || !older)
        return false;

    return (newer - older) <= CORRELATION_WINDOW;
}

static bool within_30s(unsigned long start)
{
    if (!start)
        return false;

    return (jiffies - start) <= (30 * HZ);
}

static bool within_60s(unsigned long start)
{
    if (!start)
        return false;

    return (jiffies - start) <= (60 * HZ);
}

/* ---------------------------------------------------------- */

void add_risk(struct process_profile *profile,
              unsigned int score)
{
    if (!profile)
        return;

    profile->risk_score += score;

    profile->risk_percent =
        calculate_risk_percent(profile->risk_score);
}

/* ---------------------------------------------------------- */

enum myids_alert_level
get_alert_level(unsigned long score)
{
    if (score >= 100)
        return ALERT_CRITICAL;

    if (score >= 60)
        return ALERT_HIGH;

    if (score >= 30)
        return ALERT_SUSPICIOUS;

    return ALERT_NORMAL;
}

/* ---------------------------------------------------------- */

static bool is_sensitive_file(const char *path)
{
    if (!path)
        return false;

    if (!strcmp(path, "/etc/shadow"))
        return true;

    if (!strcmp(path, "/etc/sudoers"))
        return true;

    return false;
}

/* ---------------------------------------------------------- */

static bool is_suspicious_exec(const char *path)
{
    if (!path)
        return false;

    if (!strncmp(path, "/tmp/", 5))
        return true;

    if (!strncmp(path, "/var/tmp/", 9))
        return true;

    if (!strncmp(path, "/dev/shm/", 9))
        return true;

    return false;
}

/* ---------------------------------------------------------- */

static const char *alert_to_string(
        enum myids_alert_level level)
{
    switch (level)
    {
        case ALERT_CRITICAL:
            return "CRITICAL";

        case ALERT_HIGH:
            return "HIGH";

        case ALERT_SUSPICIOUS:
            return "SUSPICIOUS";

        default:
            return "NORMAL";
    }
}

/* ---------------------------------------------------------- */

static void generate_alert(
        struct process_profile *profile)
{
    enum myids_alert_level level;

    if (!profile)
        return;

    /*
     * Prevent replaying old alerts
     */
    if (!profile->alert_pending)
        return;

    level = get_alert_level(profile->risk_score);

    if (level == ALERT_NORMAL)
        return;

    pr_warn(
        "[MYIDS][%s]\n"
        "PID=%d\n"
        "UID=%u\n"
        "Risk=%u%%\n"
        "Classification=%s\n"
        "Reason=%s\n",
        alert_to_string(level),
        profile->pid,
        __kuid_val(profile->uid),
        profile->risk_percent,
        profile->classification,
        profile->reason
    );

    profile->alert_pending = false;
}

void evaluate_risk(struct process_profile *profile,
                   struct myids_event *event)
{
    if (!profile || !event)
        return;

    /* ---------------- Risk Decay ---------------- */

    if (time_after(jiffies,
                   profile->last_decay + (5 * 60 * HZ)))
    {
        if (profile->risk_score >= 10)
            profile->risk_score -= 10;
        else
            profile->risk_score = 0;

        profile->last_decay = jiffies;

        profile->risk_percent =
            calculate_risk_percent(profile->risk_score);
    }

    switch (event->type)
    {
    /* ------------------------------------------------ */
    /* EXECUTION                                         */
    /* ------------------------------------------------ */

    case EVENT_EXEC:

        if (is_suspicious_exec(event->resource))
        {
            add_risk(profile, 10);

            profile->alert_pending = true;

            profile->suspicious_exec_count++;

            profile->last_tmp_exec = jiffies;

            if (!profile->first_tmp_exec_burst)
                profile->first_tmp_exec_burst = jiffies;

            profile->tmp_exec_burst_count++;

            strscpy(profile->classification,
                    "Suspicious Execution",
                    sizeof(profile->classification));

            strscpy(profile->reason,
                    "Executed from temporary directory",
                    sizeof(profile->reason));

            pr_info("[MYIDS] Suspicious execution: %s\n",
                    event->resource);

            /*
             * Dropper Activity
             */
            if (!profile->dropper_activity_fired &&
                profile->tmp_exec_burst_count >= 5 &&
                within_60s(profile->first_tmp_exec_burst))
            {
                add_risk(profile, 25);

                profile->alert_pending = true;

                profile->dropper_activity_fired = true;

                strscpy(profile->classification,
                        "Dropper Activity",
                        sizeof(profile->classification));

                strscpy(profile->reason,
                        "5 temporary executable launches within 60 seconds",
                        sizeof(profile->reason));

                pr_warn("[MYIDS] Dropper Activity Detected\n");
            }
        }

        break;

    /* ------------------------------------------------ */
    /* CREDENTIAL ACCESS                                */
    /* ------------------------------------------------ */

    case EVENT_CREDENTIAL_ACCESS:

        if (is_sensitive_file(event->resource))
        {
            if (uid_eq(profile->uid, GLOBAL_ROOT_UID))
                add_risk(profile, 2);
            else
                add_risk(profile, 15);

            profile->alert_pending = true;

            profile->last_credential_access = jiffies;

            profile->credential_access_count++;

            if (!profile->first_credential_access)
                profile->first_credential_access = jiffies;

            profile->credential_burst_count++;

            strscpy(profile->classification,
                    "Credential Access",
                    sizeof(profile->classification));

            strscpy(profile->reason,
                    "Accessed credential file",
                    sizeof(profile->reason));

            pr_info("[MYIDS] Credential access: %s\n",
                    event->resource);

            /*
             * Credential Enumeration
             */
            if (!profile->credential_enumeration_fired &&
                profile->credential_burst_count >= 5 &&
                within_30s(profile->first_credential_access))
            {
                add_risk(profile, 25);

                profile->alert_pending = true;

                profile->credential_enumeration_fired = true;

                strscpy(profile->classification,
                        "Credential Enumeration",
                        sizeof(profile->classification));

                strscpy(profile->reason,
                        "5 credential accesses within 30 seconds",
                        sizeof(profile->reason));

                pr_warn("[MYIDS] Credential Enumeration Detected\n");
            }
        }

        break;

    /*
    case EVENT_PTRACE:
        ...
    */
    default:
        break;
    }

    /* ------------------------------------------------ */
    /* Correlation: Exec -> Credential                  */
    /* ------------------------------------------------ */

    if (!profile->rule_exec_cred_fired &&
        within_window(profile->last_credential_access,
                      profile->last_tmp_exec))
    {
        add_risk(profile, 25);

        profile->alert_pending = true;

        profile->rule_exec_cred_fired = true;

        strscpy(profile->classification,
                "Credential Reconnaissance",
                sizeof(profile->classification));

        strscpy(profile->reason,
                "Executed temporary file followed by credential access",
                sizeof(profile->reason));

        pr_warn("[MYIDS] Correlation: Exec -> Credential\n");
    }

    /* ------------------------------------------------ */
    /* Multi-stage Attack                               */
    /* ------------------------------------------------ */

    if (!profile->multi_stage_attack_fired &&
        profile->dropper_activity_fired &&
        profile->credential_enumeration_fired)
    {
        add_risk(profile, 40);

        profile->alert_pending = true;

        profile->multi_stage_attack_fired = true;

        strscpy(profile->classification,
                "Credential Theft Attempt",
                sizeof(profile->classification));

        strscpy(profile->reason,
                "Multi-stage attack chain detected",
                sizeof(profile->reason));

        pr_warn("[MYIDS] Credential Theft Attempt Detected\n");
    }

    /* ------------------------------------------------ */

    generate_alert(profile);
}