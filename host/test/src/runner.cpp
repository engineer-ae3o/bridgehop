#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest.hpp"
#include "test/runner.hpp"


namespace test {

    [[nodiscard]] int runner(int argc, char** argv) {
        return doctest::Context(argc, argv).run();
    }

} // namespace test
