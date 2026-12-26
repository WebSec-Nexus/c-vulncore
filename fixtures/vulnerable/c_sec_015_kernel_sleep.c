// Synthetic test fixture: C-SEC-015 Vulnerable
// Calling sleeping function / GFP_KERNEL allocation inside spinlock and RCU atomic context

void test_sleep_in_spinlock(spinlock_t *lock) {
    spin_lock(lock);
    // VULNERABLE: msleep inside spinlock atomic context
    msleep(100);
    spin_unlock(lock);
}

void test_gfp_kernel_in_spinlock(spinlock_t *lock) {
    spin_lock(lock);
    // VULNERABLE: kmalloc with GFP_KERNEL inside spinlock
    void *ptr = kmalloc(1024, GFP_KERNEL);
    spin_unlock(lock);
    if (ptr) kfree(ptr);
}
