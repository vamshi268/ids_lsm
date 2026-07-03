#ifndef _HOOKS_H
#define _HOOKS_H

#include "myids.h"

int myids_bprm_check_security(
	struct linux_binprm *bprm);

int myids_file_open(
	struct file *file);

int myids_ptrace_access_check(
	struct task_struct *child,
	unsigned int mode);

void myids_add_hooks(void);

#endif

#ifndef _HOOKS_H
#define _HOOKS_H

#include "myids.h"

int myids_bprm_check_security(struct linux_binprm *bprm);
int myids_file_open(struct file *file);
int myids_ptrace_access_check(struct task_struct *child, unsigned int mode);

void myids_add_hooks(void);

#endif
