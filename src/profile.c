#include <linux/slab.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uidgid.h>

#include "profile.h"

DEFINE_HASHTABLE(profile_table, 10);

/* ---------------------------------------------------------- */
/* Find profile by UID                                         */
/* ---------------------------------------------------------- */

struct process_profile *find_profile_uid(kuid_t uid)
{
    struct process_profile *profile;
    int bkt;

    hash_for_each(profile_table, bkt, profile, node)
    {
        if (uid_eq(profile->uid, uid))
            return profile;
    }

    return NULL;
}

/* ---------------------------------------------------------- */
/* Create profile                                              */
/* ---------------------------------------------------------- */

struct process_profile *create_profile_uid(kuid_t uid)
{
    struct process_profile *profile;

    profile = kmalloc(sizeof(*profile), GFP_KERNEL);

    if (!profile)
        return NULL;

    memset(profile, 0, sizeof(*profile));

    profile->uid = uid;

    profile->pid = current->pid;

    profile->parent_pid = current->real_parent->pid;

    profile->first_seen = jiffies;

    profile->last_activity = jiffies;

    profile->last_decay = jiffies;

    profile->risk_score = 0;

    profile->risk_percent = 0;

    profile->alert_pending = false;

    strscpy(profile->classification,
            "None",
            sizeof(profile->classification));

    strscpy(profile->reason,
            "None",
            sizeof(profile->reason));

    hash_add(profile_table,
             &profile->node,
             __kuid_val(uid));

    return profile;
}

/* ---------------------------------------------------------- */
/* Delete profile                                              */
/* ---------------------------------------------------------- */

void delete_profile_uid(kuid_t uid)
{
    struct process_profile *profile;

    profile = find_profile_uid(uid);

    if (!profile)
        return;

    hash_del(&profile->node);

    kfree(profile);
}

/* ---------------------------------------------------------- */
/* Event History                                               */
/* ---------------------------------------------------------- */

static void add_event_history(
        struct process_profile *profile,
        u8 type)
{
    profile->history[
        profile->history_index].type = type;

    profile->history[
        profile->history_index].timestamp = jiffies;

    profile->history_index =
        (profile->history_index + 1)
        % EVENT_HISTORY_SIZE;
}

/* ---------------------------------------------------------- */
/* Update Profile                                              */
/* ---------------------------------------------------------- */

void update_profile_event(
        struct process_profile *profile,
        struct myids_event *event)
{
    if (!profile || !event)
        return;

    /* Update latest process information */
    profile->pid = event->pid;
    profile->parent_pid = event->parent_pid;
    profile->uid = event->uid;

    profile->last_activity = jiffies;

    add_event_history(profile, event->type);

    switch (event->type)
    {
        case EVENT_EXEC:

            profile->exec_count++;

            break;

        case EVENT_CREDENTIAL_ACCESS:

            profile->credential_access_count++;

            break;

        case EVENT_PTRACE:

            profile->ptrace_count++;

            break;

        default:

            break;
    }
}

/* ---------------------------------------------------------- */
/* Initialize Profile Manager                                 */
/* ---------------------------------------------------------- */

void profile_manager_init(void)
{
    hash_init(profile_table);
}

/* ---------------------------------------------------------- */
/* Cleanup Profile Manager                                    */
/* ---------------------------------------------------------- */

void profile_manager_cleanup(void)
{
    int bkt;

    struct process_profile *profile;

    struct hlist_node *tmp;

    hash_for_each_safe(profile_table,
                       bkt,
                       tmp,
                       profile,
                       node)
    {
        hash_del(&profile->node);

        kfree(profile);
    }
}