#ifdef BUILD_TESTS
#include "test/runner.hpp"
#endif

#ifdef RUN_SIMULATOR
#include "simulator/run.hpp"
#endif


int main(int argc, char** argv) {
#ifdef BUILD_TESTS
    if (int ret = test::runner(argc, argv); ret != 0) {
        return ret;
    }
#else
    (void)argc;
    (void)argv;
#endif
#ifdef RUN_SIMULATOR
    simulator::run();
#endif
}
