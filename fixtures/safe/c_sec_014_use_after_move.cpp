// Safe Fixture: C-SEC-014 Use-After-Move Inspection
#include <utility>
#include <vector>

void test_use_after_move_safe(void) {
    std::vector<int> a;
    std::vector<int> b = std::move(a);
    b.push_back(10);
}
