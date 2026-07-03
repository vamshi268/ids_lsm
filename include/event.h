#ifndef _EVENT_H
#define _EVENT_H

#include "myids.h"

struct myids_event
{
    enum myids_event_type type;

    /* Process that generated the event */
    pid_t pid;

    /* Parent process */
    pid_t parent_pid;

    /* Behavioural profile key */
    kuid_t uid;

    /* Event timestamp */
    unsigned long timestamp;

    /* Resource associated with the event */
    char resource[128];

    /* Used only for EVENT_PTRACE */
    pid_t target_pid;
};

/* Event processing entry point */
void process_event(struct myids_event *event);

#endif