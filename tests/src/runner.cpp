#define DOCTEST_CONFIG_IMPLEMENT
#include "../doctest/doctest.hpp"
#include "tests/runner.hpp"


namespace test {

    [[nodiscard]] int runner(int argc, char** argv) {
        // Run all Unit and Integration tests
        doctest::Context context(argc, argv);
        context.setOption("no-breaks", true);
        return context.run();
    }

} // namespace test
