// Synthetic test fixture: C-SEC-015 Safe
// Atomic non-blocking allocations and sleeping outside lock contexts

void test_safe_atomic_alloc(spinlock_t *lock) {
    spin_lock(lock);
    // SAFE: GFP_ATOMIC used inside spinlock
    void *ptr = kmalloc(1024, GFP_ATOMIC);
    spin_unlock(lock);
    if (ptr) kfree(ptr);
}

void test_safe_sleep_after_unlock(spinlock_t *lock) {
    spin_lock(lock);
    // critical section
    spin_unlock(lock);

    // SAFE: msleep called outside spinlock atomic context
    msleep(100);
}
