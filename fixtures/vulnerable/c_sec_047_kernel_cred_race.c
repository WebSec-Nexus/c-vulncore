// Vulnerable Kernel Credential & Task Struct Security Program - C-SEC-047
// 1. Direct in-place mutation of immutable struct cred without RCU copy-on-write
// 2. Unsafe capability grant in bpf_lsm_capable without &init_user_ns verification

#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/bpf.h>

void unsafe_modify_task_cred(struct task_struct *task) {
    // Vulnerable 1: Direct mutation of task->cred without prepare_creds() / commit_creds()
    task->cred->uid.val = 0;
    task->cred->euid.val = 0;
    task->cred->cap_effective.cap[0] = 0xffffffff;
}

int bpf_lsm_capable(const struct cred *cred, struct user_namespace *ns, int cap) {
    // Vulnerable 2: Grants capability without verifying target is initial user namespace (&init_user_ns)
    if (cap == 21) {
        return 0;
    }
    return -EPERM;
}
