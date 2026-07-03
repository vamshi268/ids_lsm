#include "hooks.h"
#include "event.h"

#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/string.h>

static void get_file_path(struct file *file,
                          char *buffer,
                          size_t size)
{
    char *tmp;

    if (!file || !buffer)
        return;

    tmp = d_path(&file->f_path, buffer, size);

    if (IS_ERR(tmp))
    {
        strscpy(buffer, "unknown", size);
        return;
    }

    memmove(buffer, tmp, strlen(tmp) + 1);
}

/* ---------------------------------------------------------- */
/* EXEC                                                        */
/* ---------------------------------------------------------- */

int myids_bprm_check_security(struct linux_binprm *bprm)
{
    struct myids_event event;

    memset(&event, 0, sizeof(event));

    event.type = EVENT_EXEC;

    event.pid = current->pid;
    event.parent_pid = current->real_parent->pid;
    event.uid = current_uid();

    event.timestamp = jiffies;

    if (bprm->file)
    {
        get_file_path(bprm->file,
                      event.resource,
                      sizeof(event.resource));
    }

    process_event(&event);

    return 0;
}

/* ---------------------------------------------------------- */
/* FILE OPEN                                                   */
/* ---------------------------------------------------------- */

int myids_file_open(struct file *file)
{
    struct myids_event event;

    memset(&event, 0, sizeof(event));

    event.type = EVENT_CREDENTIAL_ACCESS;

    event.pid = current->pid;
    event.parent_pid = current->real_parent->pid;
    event.uid = current_uid();

    event.timestamp = jiffies;

    get_file_path(file,
                  event.resource,
                  sizeof(event.resource));

    /*
     * Monitor only credential files.
     * This avoids huge amounts of noise.
     */
    if (strcmp(event.resource, "/etc/shadow") &&
        strcmp(event.resource, "/etc/sudoers"))
    {
        return 0;
    }

    process_event(&event);

    return 0;
}

/* ---------------------------------------------------------- */
/* PTRACE                                                      */
/* ---------------------------------------------------------- */

int myids_ptrace_access_check(struct task_struct *child,
                              unsigned int mode)
{
    /*
     * Disabled for demo because ptrace generates
     * a lot of noise during normal debugging.
     *
     * Re-enable later if needed.
     */

    /*
    struct myids_event event;

    if (uid_eq(current_uid(), GLOBAL_ROOT_UID))
        return 0;

    if (current->pid == child->pid)
        return 0;

    memset(&event, 0, sizeof(event));

    event.type = EVENT_PTRACE;

    event.pid = current->pid;
    event.parent_pid = current->real_parent->pid;
    event.uid = current_uid();

    event.timestamp = jiffies;

    event.target_pid = child->pid;

    process_event(&event);
    */

    return 0;
}

/* ---------------------------------------------------------- */
/* LSM Registration                                            */
/* ---------------------------------------------------------- */

static struct security_hook_list myids_hooks[] = {

    LSM_HOOK_INIT(
        bprm_check_security,
        myids_bprm_check_security),

    LSM_HOOK_INIT(
        file_open,
        myids_file_open),

    LSM_HOOK_INIT(
        ptrace_access_check,
        myids_ptrace_access_check),
};

void myids_add_hooks(void)
{
    security_add_hooks(myids_hooks,
                       ARRAY_SIZE(myids_hooks),
                       "myids");
}