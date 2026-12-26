// Vulnerable Fixture: C-SEC-013 Smart Pointer Lifetime Escape
#include <memory>
#include <iostream>

void test_smart_ptr_escape(void) {
    std::unique_ptr<int> ptr = std::make_unique<int>(42);
    int* raw = ptr.get();
    ptr.reset();
    std::cout << *raw << std::endl;
}
