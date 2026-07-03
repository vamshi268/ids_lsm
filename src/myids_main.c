#include "myids.h"
#include "profile.h"
#include "hooks.h"

/*
 * Debug logging.
 * Default OFF so only real alerts appear.
 */
bool myids_debug = false;

static int __init myids_init(void)
{
    pr_info("[MYIDS] Initializing Behavioral IDS\n");

    profile_manager_init();

    myids_add_hooks();

    pr_info("[MYIDS] Hooks Registered\n");

    return 0;
}

DEFINE_LSM(myids) = {
    .name = "myids",
    .init = myids_init,
};