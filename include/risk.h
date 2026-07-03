#ifndef _RISK_H
#define _RISK_H

#include "profile.h"
#include "event.h"

void add_risk(
    struct process_profile *profile,
    unsigned int score);

void evaluate_risk(
    struct process_profile *profile,
    struct myids_event *event);

enum myids_alert_level get_alert_level(
    unsigned long score);

#endif

#ifndef _RISK_H
#define _RISK_H

#include "profile.h"
#include "event.h"

struct myids_event;

void add_risk(struct process_profile *profile, unsigned int score);

void evaluate_risk(struct process_profile *profile,
                    struct myids_event *event);

enum myids_alert_level get_alert_level(unsigned long percent);

#endif
