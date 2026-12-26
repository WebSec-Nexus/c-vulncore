// Synthetic test fixture: C-SEC-016 Safe
// Properly balanced lock acquisition and symmetric release on all exit paths

int test_balanced_early_exit(spinlock_t *lock, int err) {
    spin_lock(lock);
    if (err) {
        // SAFE: unlocked prior to early return
        spin_unlock(lock);
        return -1;
    }
    spin_unlock(lock);
    return 0;
}

void test_sequential_locking(mutex_t *mtx) {
    mutex_lock(mtx);
    // critical section 1
    mutex_unlock(mtx);

    // SAFE: re-acquiring after prior release
    mutex_lock(mtx);
    // critical section 2
    mutex_unlock(mtx);
}
