#include "event.h"
#include "profile.h"
#include "risk.h"

static void log_event(struct myids_event *event)
{
    /*
     * Debug logging only.
     * Disabled by default to avoid flooding dmesg.
     */
    if (!myids_debug)
        return;

    pr_info("[MYIDS][debug] Event=%d PID=%d UID=%u Resource=%s\n",
            event->type,
            event->pid,
            __kuid_val(event->uid),
            event->resource);
}

void process_event(struct myids_event *event)
{
    struct process_profile *profile;

    if (!event)
        return;

    log_event(event);

    /*
     * Correlate by UID.
     * Every process executed by the same user contributes
     * to a single behavioural profile.
     */
    profile = find_profile_uid(event->uid);

    if (!profile)
    {
        profile = create_profile_uid(event->uid);

        if (!profile)
        {
            pr_err("[MYIDS] Failed to create behavioral profile\n");
            return;
        }
    }

    update_profile_event(profile, event);

    evaluate_risk(profile, event);
}

EXPORT_SYMBOL(process_event);