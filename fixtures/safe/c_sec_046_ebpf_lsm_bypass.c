// Safe eBPF LSM Security Program - C-SEC-046
// 1. Sleepable hook execution under SEC("lsm.s/...")
// 2. Canonical path resolution via bpf_d_path() with strict ret < 0 verification
// 3. Strict negative errno return (-EPERM, -EACCES) to deny access

#include <linux/bpf.h>

SEC("lsm.s/file_open")
int bpf_lsm_file_open(struct file *file) {
    char path_buf[256];

    // Safe: Invokes bpf_d_path in sleepable LSM context and validates negative return code
    long ret = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));
    if (ret < 0) {
        return -EPERM;
    }

    // Safe: Canonical path prefix comparison with negative errno denial
    if (path_buf[0] == '/' && path_buf[1] == 'e' && path_buf[2] == 't' && path_buf[3] == 'c') {
        return -EACCES;
    }

    return 0;
}
