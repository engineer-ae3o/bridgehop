// Tests for utils/mutex.hpp (scoped_lock_t)

#include "test_platform.hpp"

#include "utils/mutex.hpp"

#include <type_traits>


TEST_CASE("the lock takes the mutex when created and gives it back when destroyed") {
    fake::reset_all();

    CHECK(fake::mutex_t::take_count == 0u);
    CHECK_FALSE(fake::mutex_t::is_locked());

    {
        fake::mutex_t              mutex;
        bhop::utils::scoped_lock_t lock(mutex);
        CHECK(fake::mutex_t::take_count == 1u);
        CHECK(fake::mutex_t::give_count == 0u);
        CHECK(fake::mutex_t::is_locked());
    }

    CHECK(fake::mutex_t::take_count == 1u);
    CHECK(fake::mutex_t::give_count == 1u);
    CHECK_FALSE(fake::mutex_t::is_locked());
}

TEST_CASE("the lock is given back on an early return") {
    fake::reset_all();
    fake::mutex_t mutex;

    auto work = [&mutex](bool return_early) {
        bhop::utils::scoped_lock_t lock(mutex);
        if (return_early) {
            return 1;
        }
        return 2;
    };

    CHECK(work(true) == 1);
    CHECK_FALSE(fake::mutex_t::is_locked());
    CHECK(work(false) == 2);
    CHECK_FALSE(fake::mutex_t::is_locked());

    CHECK(fake::mutex_t::take_count == 2u);
    CHECK(fake::mutex_t::give_count == 2u);
}

TEST_CASE("the lock cannot be copied or moved") {
    using lock_t = bhop::utils::scoped_lock_t<fake::mutex_t>;
    CHECK_FALSE(std::is_copy_constructible_v<lock_t>);
    CHECK_FALSE(std::is_move_constructible_v<lock_t>);
    CHECK_FALSE(std::is_copy_assignable_v<lock_t>);
    CHECK_FALSE(std::is_move_assignable_v<lock_t>);
}
