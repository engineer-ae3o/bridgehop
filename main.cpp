#if defined(BUILD_TESTS)
#include "test/runner.hpp"
#endif

#if defined(RUN_SIMULATOR)
#include "simulator/run.hpp"
#endif


int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
#if defined(BUILD_TESTS)
    if (int ret = test::runner(argc, argv); ret != 0) {
        return ret;
    }
#endif
#if defined(RUN_SIMULATOR)
    simulator::run();
#endif
}
