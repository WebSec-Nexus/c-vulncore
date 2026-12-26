// Safe Fixture: C-SEC-013 Smart Pointer Lifetime Escape
#include <memory>
#include <iostream>

void test_smart_ptr_safe(void) {
    std::unique_ptr<int> ptr = std::make_unique<int>(42);
    if (ptr) {
        std::cout << *ptr << std::endl;
    }
}
