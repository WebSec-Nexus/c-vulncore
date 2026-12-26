// Vulnerable eBPF LSM Security Program - C-SEC-046
// 1. Inspects leaf dentry name (dentry->d_name.name) without bpf_d_path() canonical resolution
// 2. Returns positive errno EPERM (interpreted as permission granted in Linux LSM semantics)
// 3. Invokes sleepable helper bpf_d_path inside non-sleepable SEC("lsm/...") hook

#include <linux/bpf.h>

SEC("lsm/file_open")
int bpf_lsm_file_open(struct file *file) {
    // Vulnerable 1: Leaf dentry inspection bypasses directory hierarchy
    const char *name = file->f_path.dentry->d_name.name;
    if (name[0] == 's' && name[1] == 'h') {
        // Vulnerable 2: Returning positive errno (EPERM = 1) allows execution in LSM
        return EPERM;
    }

    return 0;
}

SEC("lsm/bprm_check_security")
int bpf_lsm_bprm_check_security(struct linux_binprm *bprm) {
    char path_buf[256];
    // Vulnerable 3: Calling sleepable helper in non-sleepable SEC("lsm/...") without error check
    bpf_d_path(&bprm->file->f_path, path_buf, sizeof(path_buf));
    return 0;
}
