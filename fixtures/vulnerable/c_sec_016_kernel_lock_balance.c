// Synthetic test fixture: C-SEC-016 Vulnerable
// Missing unlock on early exit and self-deadlock double locking

int test_early_return_lock_leak(spinlock_t *lock, int err) {
    spin_lock(lock);
    if (err) {
        // VULNERABLE: return without spin_unlock(lock)
        return -1;
    }
    spin_unlock(lock);
    return 0;
}

void test_double_locking(mutex_t *mtx) {
    mutex_lock(mtx);
    // VULNERABLE: double lock on mtx without release causes self-deadlock
    mutex_lock(mtx);
    mutex_unlock(mtx);
}
