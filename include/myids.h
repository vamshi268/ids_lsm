#ifndef _MYIDS_H
#define _MYIDS_H

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/security.h>
#include <linux/lsm_hooks.h>

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/binfmts.h>
#include <linux/ptrace.h>

#include <linux/sched.h>
#include <linux/sched/signal.h>

#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/jiffies.h>

#define MYIDS_NAME "myids"

#define EVENT_HISTORY_SIZE 8

/*
 * Debug logging.
 * Disabled by default so only real alerts appear in dmesg.
 */
extern bool myids_debug;

/*
 * Event Types
 */
enum myids_event_type
{
    EVENT_EXEC = 1,
    EVENT_CREDENTIAL_ACCESS,
    EVENT_PTRACE
};

/*
 * Alert Levels
 */
enum myids_alert_level
{
    ALERT_NORMAL = 0,
    ALERT_SUSPICIOUS,
    ALERT_HIGH,
    ALERT_CRITICAL
};

#endif